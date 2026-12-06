## S429-R429-A 静态取证报告（hy4/executor）

- 目标文件: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- 文件大小: 4825360 bytes
- SHA256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- SHA256 期望: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- SHA256 校验: PASS
- 实际轮次: __FILL_BY_LEAD__
- 耗时: __FILL_BY_LEAD__
- 是否 OVERTIME: __FILL_BY_LEAD__

### 1. PE 段表与 .text 边界

| section | RVA | VSize | file_off | RawSize |
|---|---:|---:|---:|---:|
| .text | 0x00001000 | 0x3df38d | 0x00001000 | 0x3e0000 |
| .rdata | 0x003e1000 | 0x30074 | 0x003e1000 | 0x31000 |
| .data | 0x00412000 | 0x367be4 | 0x00412000 | 0x6c000 |
| .rsrc | 0x0077a000 | 0x18128 | 0x0047e000 | 0x19000 |
| .detour | 0x00793000 | 0x2718 | 0x00497000 | 0x3000 |

- .text RVA 范围: `0x00001000..0x003e038d`
- .text VA 范围: `0x00401000..0x007e038d` (size=0x3df38d)
- .text 文件偏移范围: `0x00001000..0x003e038d`

### 2. 4 字节小端序列命中与逐候选单指令解码

口径: 全文件 `bytes.find` 粗扫；每个命中点取 VA-8..VA-1 共 8 个候选起点，仅对候选点做 detail=True 单指令解码（窗口<=16B），按 (起点VA,字节,mnemonic,op_str,分类) 去重。

- PE ImageBase = 0x00400000
- 口径声明（实测）: 0x7e1668 与 0x7e3a2c 均落在 .rdata 的 VA 区间 (0x7e1000..0x7e3a74, 即 ImageBase+RVA 0x3e1000..0x3e3a74)，故这两值是 VA 而非 RVA；若按 RVA 解读则得到 0xbe1668/0xbe3a2c，超出所有节 (<no-raw-mapping>)。本脚本仍并输出「RVA→VA 口径」作对照并明确标注 out-of-range，主结论以 literal-VA（真 VA）口径为准。写点 0x47aa3c/0x47a9e3 亦为真 VA（.text）。

#### `68167e00` target imm=0x007e1668 | 口径=literal-VA | 映射 VA=0x00be1668 | 全文件命中 222 处

| # | file_off | VA | section | 主分类 | 候选记录数 |
|---:|---:|---:|---|---|---:|
| 1 | 0x000014c8 | 0x004014c8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 2 | 0x00001563 | 0x00401563 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 3 | 0x00001955 | 0x00401955 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 4 | 0x000019bc | 0x004019bc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 5 | 0x00006c83 | 0x00406c83 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 6 | 0x00028d83 | 0x00428d83 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 7 | 0x00028dc9 | 0x00428dc9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 8 | 0x0005f11c | 0x0045f11c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 9 | 0x0005f146 | 0x0045f146 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 10 | 0x0005fb20 | 0x0045fb20 | .text | 反汇编歧义 | 8 |
| 11 | 0x00065a35 | 0x00465a35 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 12 | 0x00065ad5 | 0x00465ad5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 13 | 0x00073ee4 | 0x00473ee4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 14 | 0x00073fa1 | 0x00473fa1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 15 | 0x00079552 | 0x00479552 | .text | 反汇编歧义 | 8 |
| 16 | 0x0007a9e5 | 0x0047a9e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 17 | 0x0007aa12 | 0x0047aa12 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 18 | 0x0007aa3e | 0x0047aa3e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 19 | 0x0009c06f | 0x0049c06f | .text | 反汇编歧义 | 8 |
| 20 | 0x0009c53a | 0x0049c53a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 21 | 0x0009c588 | 0x0049c588 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 22 | 0x0009ca84 | 0x0049ca84 | .text | 反汇编歧义 | 8 |
| 23 | 0x0009d1d5 | 0x0049d1d5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 24 | 0x0009d379 | 0x0049d379 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 25 | 0x0009d443 | 0x0049d443 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 26 | 0x0009d666 | 0x0049d666 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 27 | 0x0009db58 | 0x0049db58 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 28 | 0x0009e396 | 0x0049e396 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 29 | 0x000a3955 | 0x004a3955 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 30 | 0x000a39fc | 0x004a39fc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 31 | 0x000b6c74 | 0x004b6c74 | .text | 反汇编歧义 | 8 |
| 32 | 0x000b9680 | 0x004b9680 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 33 | 0x000c493b | 0x004c493b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 34 | 0x000c91a0 | 0x004c91a0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 35 | 0x000f1bc7 | 0x004f1bc7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 36 | 0x000f1c8a | 0x004f1c8a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 37 | 0x000f1e16 | 0x004f1e16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 38 | 0x000f1eab | 0x004f1eab | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 39 | 0x000f301f | 0x004f301f | .text | 反汇编歧义 | 8 |
| 40 | 0x000f37eb | 0x004f37eb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 41 | 0x0012cc95 | 0x0052cc95 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 42 | 0x0012cd56 | 0x0052cd56 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 43 | 0x0012cf07 | 0x0052cf07 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 44 | 0x0012cff2 | 0x0052cff2 | .text | 反汇编歧义 | 8 |
| 45 | 0x0012d00b | 0x0052d00b | .text | 反汇编歧义 | 8 |
| 46 | 0x0013049b | 0x0053049b | .text | 反汇编歧义 | 8 |
| 47 | 0x00130a78 | 0x00530a78 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 48 | 0x00130b10 | 0x00530b10 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 49 | 0x00130ba5 | 0x00530ba5 | .text | 反汇编歧义 | 8 |
| 50 | 0x0013165f | 0x0053165f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 51 | 0x001317b9 | 0x005317b9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 52 | 0x00131835 | 0x00531835 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 53 | 0x0013186e | 0x0053186e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 54 | 0x00131894 | 0x00531894 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 55 | 0x00133edc | 0x00533edc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 56 | 0x00133f29 | 0x00533f29 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 57 | 0x0013512c | 0x0053512c | .text | 反汇编歧义 | 8 |
| 58 | 0x00135a62 | 0x00535a62 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 59 | 0x00135a8c | 0x00535a8c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 60 | 0x00137d62 | 0x00537d62 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 61 | 0x00137db7 | 0x00537db7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 62 | 0x00138cab | 0x00538cab | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 63 | 0x00138d24 | 0x00538d24 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 64 | 0x00138f48 | 0x00538f48 | .text | 反汇编歧义 | 8 |
| 65 | 0x001466f7 | 0x005466f7 | .text | 反汇编歧义 | 8 |
| 66 | 0x00146736 | 0x00546736 | .text | 反汇编歧义 | 8 |
| 67 | 0x00146cdf | 0x00546cdf | .text | 反汇编歧义 | 8 |
| 68 | 0x001470f5 | 0x005470f5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 69 | 0x00159312 | 0x00559312 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 70 | 0x00159656 | 0x00559656 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 71 | 0x0015ce5e | 0x0055ce5e | .text | 反汇编歧义 | 8 |
| 72 | 0x001962db | 0x005962db | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 73 | 0x001979df | 0x005979df | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 74 | 0x00197cdd | 0x00597cdd | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 75 | 0x00197d20 | 0x00597d20 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 76 | 0x00197f1c | 0x00597f1c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 77 | 0x00197f60 | 0x00597f60 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 78 | 0x001b3e74 | 0x005b3e74 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 79 | 0x001b4185 | 0x005b4185 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 80 | 0x001b424d | 0x005b424d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 81 | 0x001b8bb9 | 0x005b8bb9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 82 | 0x001b9eb7 | 0x005b9eb7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 83 | 0x001ba952 | 0x005ba952 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 84 | 0x001bfb4b | 0x005bfb4b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 85 | 0x001c0707 | 0x005c0707 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 86 | 0x001c0773 | 0x005c0773 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 87 | 0x001c13b8 | 0x005c13b8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 88 | 0x001c1451 | 0x005c1451 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 89 | 0x001cb5e8 | 0x005cb5e8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 90 | 0x001cb6a4 | 0x005cb6a4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 91 | 0x001ccc00 | 0x005ccc00 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 92 | 0x001cce15 | 0x005cce15 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 93 | 0x001ce613 | 0x005ce613 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 94 | 0x001ce784 | 0x005ce784 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 95 | 0x001cf0c3 | 0x005cf0c3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 96 | 0x001cf3c5 | 0x005cf3c5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 97 | 0x001cf5d4 | 0x005cf5d4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 98 | 0x001d305e | 0x005d305e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 99 | 0x001d30a5 | 0x005d30a5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 100 | 0x001d5c74 | 0x005d5c74 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 101 | 0x001d687c | 0x005d687c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 102 | 0x001d7cb7 | 0x005d7cb7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 103 | 0x001e53c5 | 0x005e53c5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 104 | 0x001e6616 | 0x005e6616 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 105 | 0x001e66b8 | 0x005e66b8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 106 | 0x001e7883 | 0x005e7883 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 107 | 0x001e7c6f | 0x005e7c6f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 108 | 0x001e7e58 | 0x005e7e58 | .text | 反汇编歧义 | 8 |
| 109 | 0x001f7b3d | 0x005f7b3d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 110 | 0x001f7cc1 | 0x005f7cc1 | .text | 反汇编歧义 | 8 |
| 111 | 0x001f7d69 | 0x005f7d69 | .text | 反汇编歧义 | 8 |
| 112 | 0x001f7e61 | 0x005f7e61 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 113 | 0x001f7f9f | 0x005f7f9f | .text | 反汇编歧义 | 8 |
| 114 | 0x001f803b | 0x005f803b | .text | 反汇编歧义 | 8 |
| 115 | 0x001f8267 | 0x005f8267 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 116 | 0x001f8451 | 0x005f8451 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 117 | 0x001f8477 | 0x005f8477 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 118 | 0x001f8611 | 0x005f8611 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 119 | 0x001f8633 | 0x005f8633 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 120 | 0x001f8815 | 0x005f8815 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 121 | 0x001f8837 | 0x005f8837 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 122 | 0x001f8a31 | 0x005f8a31 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 123 | 0x001f8a57 | 0x005f8a57 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 124 | 0x001f8cc7 | 0x005f8cc7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 125 | 0x001f8e89 | 0x005f8e89 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 126 | 0x001f8ff3 | 0x005f8ff3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 127 | 0x001f9019 | 0x005f9019 | .text | 反汇编歧义 | 8 |
| 128 | 0x001fb034 | 0x005fb034 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 129 | 0x001fba6b | 0x005fba6b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 130 | 0x001feee1 | 0x005feee1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 131 | 0x00241e97 | 0x00641e97 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 132 | 0x00241ecc | 0x00641ecc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 133 | 0x00242028 | 0x00642028 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 134 | 0x00242108 | 0x00642108 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 135 | 0x0025f6f2 | 0x0065f6f2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 136 | 0x00268bd2 | 0x00668bd2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 137 | 0x00279d6d | 0x00679d6d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 138 | 0x00279e7c | 0x00679e7c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 139 | 0x00279f33 | 0x00679f33 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 140 | 0x00283ce5 | 0x00683ce5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 141 | 0x002867f7 | 0x006867f7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 142 | 0x0028686f | 0x0068686f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 143 | 0x002875d2 | 0x006875d2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 144 | 0x00287905 | 0x00687905 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 145 | 0x00287cb5 | 0x00687cb5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 146 | 0x00287d68 | 0x00687d68 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 147 | 0x00287db5 | 0x00687db5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 148 | 0x0028eb7a | 0x0068eb7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 149 | 0x00290791 | 0x00690791 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 150 | 0x00290aaa | 0x00690aaa | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 151 | 0x00290b7a | 0x00690b7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 152 | 0x002947d3 | 0x006947d3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 153 | 0x00294af1 | 0x00694af1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 154 | 0x002951cb | 0x006951cb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 155 | 0x002953e6 | 0x006953e6 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 156 | 0x00295439 | 0x00695439 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 157 | 0x002954a7 | 0x006954a7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 158 | 0x00297a49 | 0x00697a49 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 159 | 0x00298c95 | 0x00698c95 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 160 | 0x00299967 | 0x00699967 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 161 | 0x0029a1ce | 0x0069a1ce | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 162 | 0x0029a95a | 0x0069a95a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 163 | 0x0029e0e5 | 0x0069e0e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 164 | 0x0029e4e5 | 0x0069e4e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 165 | 0x0029e6ef | 0x0069e6ef | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 166 | 0x0029e725 | 0x0069e725 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 167 | 0x0029e795 | 0x0069e795 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 168 | 0x002b5522 | 0x006b5522 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 169 | 0x002b9d84 | 0x006b9d84 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 170 | 0x002ba0fe | 0x006ba0fe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 171 | 0x002c9c02 | 0x006c9c02 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 172 | 0x002c9c47 | 0x006c9c47 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 173 | 0x0031dd5a | 0x0071dd5a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 174 | 0x00320919 | 0x00720919 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 175 | 0x0032aefe | 0x0072aefe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 176 | 0x003347f8 | 0x007347f8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 177 | 0x0033493e | 0x0073493e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 178 | 0x00334cd0 | 0x00734cd0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 179 | 0x00334d0c | 0x00734d0c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 180 | 0x0034b5fe | 0x0074b5fe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 181 | 0x00359534 | 0x00759534 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 182 | 0x00364af7 | 0x00764af7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 183 | 0x00364b13 | 0x00764b13 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 184 | 0x00364f12 | 0x00764f12 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 185 | 0x003650ed | 0x007650ed | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 186 | 0x003651a2 | 0x007651a2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 187 | 0x0036529e | 0x0076529e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 188 | 0x0036535d | 0x0076535d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 189 | 0x003654ed | 0x007654ed | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 190 | 0x00365562 | 0x00765562 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 191 | 0x003655ee | 0x007655ee | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 192 | 0x00368f16 | 0x00768f16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 193 | 0x00369114 | 0x00769114 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 194 | 0x0036c6ba | 0x0076c6ba | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 195 | 0x0036d759 | 0x0076d759 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 196 | 0x0036fc3c | 0x0076fc3c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 197 | 0x0036fcfc | 0x0076fcfc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 198 | 0x00378481 | 0x00778481 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 199 | 0x003789e3 | 0x007789e3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 200 | 0x00378aa6 | 0x00778aa6 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 201 | 0x00378b8a | 0x00778b8a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 202 | 0x00378f16 | 0x00778f16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 203 | 0x0037975d | 0x0077975d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 204 | 0x00379813 | 0x00779813 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 205 | 0x0037992d | 0x0077992d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 206 | 0x0037996d | 0x0077996d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 207 | 0x00379a23 | 0x00779a23 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 208 | 0x00379b3d | 0x00779b3d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 209 | 0x00379c7a | 0x00779c7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 210 | 0x00379dbb | 0x00779dbb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 211 | 0x00379efa | 0x00779efa | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 212 | 0x0037a03b | 0x0077a03b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 213 | 0x0037a47b | 0x0077a47b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 214 | 0x003883a0 | 0x007883a0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 215 | 0x003af9e7 | 0x007af9e7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 216 | 0x003afc9c | 0x007afc9c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 217 | 0x003afd09 | 0x007afd09 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 218 | 0x003afd76 | 0x007afd76 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 219 | 0x003afea5 | 0x007afea5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 220 | 0x003b04eb | 0x007b04eb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 221 | 0x003b0534 | 0x007b0534 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 222 | 0x003b057d | 0x007b057d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |

- 命中#1 @ file 0x000014c8 / VA 0x004014c8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004014c0 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x004014c1 | bytes=4c | dec esp | data
    - 起点 0x004014c2 | bytes=2420 | and al, 0x20 | data
    - 起点 0x004014c3 | bytes=20c7 | and bh, al | data
    - 起点 0x004014c4 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004014c5 | bytes=44 | inc esp | data
    - 起点 0x004014c6 | bytes=2420 | and al, 0x20 | data
    - 起点 0x004014c7 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#2 @ file 0x00001563 / VA 0x00401563 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0040155b | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x0040155c | bytes=4c | dec esp | data
    - 起点 0x0040155d | bytes=2420 | and al, 0x20 | data
    - 起点 0x0040155e | bytes=20c7 | and bh, al | data
    - 起点 0x0040155f | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00401560 | bytes=44 | inc esp | data
    - 起点 0x00401561 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00401562 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#3 @ file 0x00001955 / VA 0x00401955 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0040194d | bytes=90 | nop  | data
    - 起点 0x0040194e | bytes=90 | nop  | data
    - 起点 0x0040194f | bytes=90 | nop  | data
    - 起点 0x00401950 | bytes=56 | push esi | data
    - 起点 0x00401951 | bytes=8bf1 | mov esi, ecx | data
    - 起点 0x00401952 | bytes=f1 | int1  | data
    - 起点 0x00401953 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00401954 | bytes=06 | push es | data
- 命中#4 @ file 0x000019bc / VA 0x004019bc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004019b4 | bytes=98 | cwde  | data
    - 起点 0x004019b5 | bytes=94 | xchg esp, eax | data
    - 起点 0x004019b6 | bytes=0300 | add eax, dword ptr [eax] | data
    - 起点 0x004019b7 | bytes=008bcec70668 | add byte ptr [ebx + 0x6806c7ce], cl | data
    - 起点 0x004019b8 | bytes=8bce | mov ecx, esi | data
    - 起点 0x004019b9 | bytes=ce | into  | data
    - 起点 0x004019ba | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004019bb | bytes=06 | push es | data
- 命中#5 @ file 0x00006c83 / VA 0x00406c83 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00406c7b | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x00406c7c | bytes=4c | dec esp | data
    - 起点 0x00406c7d | bytes=242c | and al, 0x2c | data
    - 起点 0x00406c7e | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x00406c7f | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00406c80 | bytes=44 | inc esp | data
    - 起点 0x00406c81 | bytes=242c | and al, 0x2c | data
    - 起点 0x00406c82 | bytes=2c68 | sub al, 0x68 | data
- 命中#6 @ file 0x00028d83 / VA 0x00428d83 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00428d7b | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00428d7c | bytes=4c | dec esp | data
    - 起点 0x00428d7d | bytes=2470 | and al, 0x70 | data
    - 起点 0x00428d7e | bytes=70c7 | jo 0x428d47 | data
    - 起点 0x00428d7f | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00428d80 | bytes=44 | inc esp | data
    - 起点 0x00428d81 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00428d82 | bytes=7068 | jo 0x428dec | data
- 命中#7 @ file 0x00028dc9 / VA 0x00428dc9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00428dc1 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x00428dc2 | bytes=4c | dec esp | data
    - 起点 0x00428dc3 | bytes=2404 | and al, 4 | data
    - 起点 0x00428dc4 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x00428dc5 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00428dc6 | bytes=44 | inc esp | data
    - 起点 0x00428dc7 | bytes=2404 | and al, 4 | data
    - 起点 0x00428dc8 | bytes=0468 | add al, 0x68 | data
- 命中#8 @ file 0x0005f11c / VA 0x0045f11c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0045f114 | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x0045f115 | bytes=4c | dec esp | data
    - 起点 0x0045f116 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0045f117 | bytes=74c7 | je 0x45f0e0 | data
    - 起点 0x0045f118 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0045f119 | bytes=44 | inc esp | data
    - 起点 0x0045f11a | bytes=2474 | and al, 0x74 | data
    - 起点 0x0045f11b | bytes=7468 | je 0x45f185 | data
- 命中#9 @ file 0x0005f146 / VA 0x0045f146 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0045f13e | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0045f13f | bytes=4c | dec esp | data
    - 起点 0x0045f140 | bytes=2408 | and al, 8 | data
    - 起点 0x0045f141 | bytes=08c7 | or bh, al | data
    - 起点 0x0045f142 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0045f143 | bytes=44 | inc esp | data
    - 起点 0x0045f144 | bytes=2408 | and al, 8 | data
    - 起点 0x0045f145 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#10 @ file 0x0005fb20 / VA 0x0045fb20 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0045fb18 | bytes=94 | xchg esp, eax | data
    - 起点 0x0045fb19 | bytes=a9360083c4 | test eax, 0xc4830036 | data
    - 起点 0x0045fb1a | bytes=360083c408bf68 | add byte ptr ss:[ebx + 0x68bf08c4], al | data
    - 起点 0x0045fb1b | bytes=0083c408bf68 | add byte ptr [ebx + 0x68bf08c4], al | data
    - 起点 0x0045fb1c | bytes=83c408 | add esp, 8 | data
    - 起点 0x0045fb1d | bytes=c408 | les ecx, ptr [eax] | data
    - 起点 0x0045fb1e | bytes=08bf68167e00 | or byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0045fb1f | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#11 @ file 0x00065a35 / VA 0x00465a35 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00465a2d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x00465a2e | bytes=4c | dec esp | data
    - 起点 0x00465a2f | bytes=240c | and al, 0xc | data
    - 起点 0x00465a30 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x00465a31 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00465a32 | bytes=44 | inc esp | data
    - 起点 0x00465a33 | bytes=240c | and al, 0xc | data
    - 起点 0x00465a34 | bytes=0c68 | or al, 0x68 | data
- 命中#12 @ file 0x00065ad5 / VA 0x00465ad5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00465acd | bytes=8d4c2478 | lea ecx, [esp + 0x78] | data
    - 起点 0x00465ace | bytes=4c | dec esp | data
    - 起点 0x00465acf | bytes=2478 | and al, 0x78 | data
    - 起点 0x00465ad0 | bytes=78c7 | js 0x465a99 | data
    - 起点 0x00465ad1 | bytes=c744247868167e00 | mov dword ptr [esp + 0x78], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00465ad2 | bytes=44 | inc esp | data
    - 起点 0x00465ad3 | bytes=2478 | and al, 0x78 | data
    - 起点 0x00465ad4 | bytes=7868 | js 0x465b3e | data
- 命中#13 @ file 0x00073ee4 / VA 0x00473ee4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00473edc | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00473edd | bytes=4c | dec esp | data
    - 起点 0x00473ede | bytes=2410 | and al, 0x10 | data
    - 起点 0x00473edf | bytes=10c7 | adc bh, al | data
    - 起点 0x00473ee0 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00473ee1 | bytes=44 | inc esp | data
    - 起点 0x00473ee2 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00473ee3 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#14 @ file 0x00073fa1 / VA 0x00473fa1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00473f99 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x00473f9a | bytes=4c | dec esp | data
    - 起点 0x00473f9b | bytes=2414 | and al, 0x14 | data
    - 起点 0x00473f9c | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x00473f9d | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00473f9e | bytes=44 | inc esp | data
    - 起点 0x00473f9f | bytes=2414 | and al, 0x14 | data
    - 起点 0x00473fa0 | bytes=1468 | adc al, 0x68 | data
- 命中#15 @ file 0x00079552 / VA 0x00479552 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0047954a | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0047954b | bytes=00e8 | add al, ch | data
    - 起点 0x0047954c | bytes=e8ff18fcff | call 0x43ae50 | data
    - 起点 0x0047954d | bytes=ff18 | call ptr [eax] | data
    - 起点 0x0047954e | bytes=18fc | sbb ah, bh | data
    - 起点 0x0047954f | bytes=fc | cld  | data
    - 起点 0x00479550 | bytes=<decode-fail> |   | data
    - 起点 0x00479551 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#16 @ file 0x0007a9e5 / VA 0x0047a9e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047a9dd | bytes=ce | into  | data
    - 起点 0x0047a9de | bytes=50 | push eax | data
    - 起点 0x0047a9df | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047a9e0 | bytes=46 | inc esi | data
    - 起点 0x0047a9e1 | bytes=54 | push esp | data
    - 起点 0x0047a9e2 | bytes=00c7 | add bh, al | data
    - 起点 0x0047a9e3 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047a9e4 | bytes=06 | push es | data
- 命中#17 @ file 0x0007aa12 / VA 0x0047aa12 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047aa0a | bytes=2408 | and al, 8 | data
    - 起点 0x0047aa0b | bytes=08c6 | or dh, al | data
    - 起点 0x0047aa0c | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047aa0d | bytes=46 | inc esi | data
    - 起点 0x0047aa0e | bytes=54 | push esp | data
    - 起点 0x0047aa0f | bytes=00c7 | add bh, al | data
    - 起点 0x0047aa10 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047aa11 | bytes=06 | push es | data
- 命中#18 @ file 0x0007aa3e / VA 0x0047aa3e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047aa36 | bytes=fb | sti  | data
    - 起点 0x0047aa37 | bytes=ffc6 | inc esi | data
    - 起点 0x0047aa38 | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047aa39 | bytes=46 | inc esi | data
    - 起点 0x0047aa3a | bytes=54 | push esp | data
    - 起点 0x0047aa3b | bytes=00c7 | add bh, al | data
    - 起点 0x0047aa3c | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047aa3d | bytes=06 | push es | data
- 命中#19 @ file 0x0009c06f / VA 0x0049c06f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0049c067 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c068 | bytes=00e8 | add al, ch | data
    - 起点 0x0049c069 | bytes=e8e2edf9ff | call 0x43ae50 | data
    - 起点 0x0049c06a | bytes=e2ed | loop 0x49c059 | data
    - 起点 0x0049c06b | bytes=ed | in eax, dx | data
    - 起点 0x0049c06c | bytes=f9 | stc  | data
    - 起点 0x0049c06d | bytes=<decode-fail> |   | data
    - 起点 0x0049c06e | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#20 @ file 0x0009c53a / VA 0x0049c53a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049c532 | bytes=00c7 | add bh, al | data
    - 起点 0x0049c533 | bytes=c78424cc00000068167e00 | mov dword ptr [esp + 0xcc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049c534 | bytes=8424cc | test byte ptr [esp + ecx*8], ah | data
    - 起点 0x0049c535 | bytes=24cc | and al, 0xcc | data
    - 起点 0x0049c536 | bytes=cc | int3  | data
    - 起点 0x0049c537 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c538 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c539 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#21 @ file 0x0009c588 / VA 0x0049c588 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049c580 | bytes=00c7 | add bh, al | data
    - 起点 0x0049c581 | bytes=c78424cc00000068167e00 | mov dword ptr [esp + 0xcc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049c582 | bytes=8424cc | test byte ptr [esp + ecx*8], ah | data
    - 起点 0x0049c583 | bytes=24cc | and al, 0xcc | data
    - 起点 0x0049c584 | bytes=cc | int3  | data
    - 起点 0x0049c585 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c586 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c587 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#22 @ file 0x0009ca84 / VA 0x0049ca84 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0049ca7c | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049ca7d | bytes=00e8 | add al, ch | data
    - 起点 0x0049ca7e | bytes=e8cde3f9ff | call 0x43ae50 | data
    - 起点 0x0049ca7f | bytes=cde3 | int 0xe3 | data
    - 起点 0x0049ca80 | bytes=e3f9 | jecxz 0x49ca7b | data
    - 起点 0x0049ca81 | bytes=f9 | stc  | data
    - 起点 0x0049ca82 | bytes=<decode-fail> |   | data
    - 起点 0x0049ca83 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#23 @ file 0x0009d1d5 / VA 0x0049d1d5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d1cd | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d1ce | bytes=4c | dec esp | data
    - 起点 0x0049d1cf | bytes=240c | and al, 0xc | data
    - 起点 0x0049d1d0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d1d1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d1d2 | bytes=44 | inc esp | data
    - 起点 0x0049d1d3 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d1d4 | bytes=0c68 | or al, 0x68 | data
- 命中#24 @ file 0x0009d379 / VA 0x0049d379 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d371 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0049d372 | bytes=4c | dec esp | data
    - 起点 0x0049d373 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0049d374 | bytes=10c7 | adc bh, al | data
    - 起点 0x0049d375 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d376 | bytes=44 | inc esp | data
    - 起点 0x0049d377 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0049d378 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#25 @ file 0x0009d443 / VA 0x0049d443 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d43b | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d43c | bytes=4c | dec esp | data
    - 起点 0x0049d43d | bytes=240c | and al, 0xc | data
    - 起点 0x0049d43e | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d43f | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d440 | bytes=44 | inc esp | data
    - 起点 0x0049d441 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d442 | bytes=0c68 | or al, 0x68 | data
- 命中#26 @ file 0x0009d666 / VA 0x0049d666 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d65e | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d65f | bytes=4c | dec esp | data
    - 起点 0x0049d660 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d661 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d662 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d663 | bytes=44 | inc esp | data
    - 起点 0x0049d664 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d665 | bytes=0c68 | or al, 0x68 | data
- 命中#27 @ file 0x0009db58 / VA 0x0049db58 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049db50 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0049db51 | bytes=4c | dec esp | data
    - 起点 0x0049db52 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0049db53 | bytes=50 | push eax | data
    - 起点 0x0049db54 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049db55 | bytes=44 | inc esp | data
    - 起点 0x0049db56 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0049db57 | bytes=50 | push eax | data
- 命中#28 @ file 0x0009e396 / VA 0x0049e396 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049e38e | bytes=8d4c2458 | lea ecx, [esp + 0x58] | data
    - 起点 0x0049e38f | bytes=4c | dec esp | data
    - 起点 0x0049e390 | bytes=2458 | and al, 0x58 | data
    - 起点 0x0049e391 | bytes=58 | pop eax | data
    - 起点 0x0049e392 | bytes=c744245868167e00 | mov dword ptr [esp + 0x58], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049e393 | bytes=44 | inc esp | data
    - 起点 0x0049e394 | bytes=2458 | and al, 0x58 | data
    - 起点 0x0049e395 | bytes=58 | pop eax | data
- 命中#29 @ file 0x000a3955 / VA 0x004a3955 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004a394d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004a394e | bytes=4c | dec esp | data
    - 起点 0x004a394f | bytes=240c | and al, 0xc | data
    - 起点 0x004a3950 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004a3951 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004a3952 | bytes=44 | inc esp | data
    - 起点 0x004a3953 | bytes=240c | and al, 0xc | data
    - 起点 0x004a3954 | bytes=0c68 | or al, 0x68 | data
- 命中#30 @ file 0x000a39fc / VA 0x004a39fc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004a39f4 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004a39f5 | bytes=4c | dec esp | data
    - 起点 0x004a39f6 | bytes=240c | and al, 0xc | data
    - 起点 0x004a39f7 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004a39f8 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004a39f9 | bytes=44 | inc esp | data
    - 起点 0x004a39fa | bytes=240c | and al, 0xc | data
    - 起点 0x004a39fb | bytes=0c68 | or al, 0x68 | data
- 命中#31 @ file 0x000b6c74 / VA 0x004b6c74 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x004b6c6c | bytes=89b42420010000 | mov dword ptr [esp + 0x120], esi | data
    - 起点 0x004b6c6d | bytes=b424 | mov ah, 0x24 | data
    - 起点 0x004b6c6e | bytes=2420 | and al, 0x20 | data
    - 起点 0x004b6c6f | bytes=2001 | and byte ptr [ecx], al | data
    - 起点 0x004b6c70 | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x004b6c71 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004b6c72 | bytes=00bb68167e00 | add byte ptr [ebx + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x004b6c73 | bytes=bb68167e00 | mov ebx, 0x7e1668 | mov reg,imm
- 命中#32 @ file 0x000b9680 / VA 0x004b9680 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004b9678 | bytes=00c7 | add bh, al | data
    - 起点 0x004b9679 | bytes=c784241403000068167e00 | mov dword ptr [esp + 0x314], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004b967a | bytes=842414 | test byte ptr [esp + edx], ah | data
    - 起点 0x004b967b | bytes=2414 | and al, 0x14 | data
    - 起点 0x004b967c | bytes=1403 | adc al, 3 | data
    - 起点 0x004b967d | bytes=0300 | add eax, dword ptr [eax] | data
    - 起点 0x004b967e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004b967f | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#33 @ file 0x000c493b / VA 0x004c493b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004c4933 | bytes=00c7 | add bh, al | data
    - 起点 0x004c4934 | bytes=c78424a000000068167e00 | mov dword ptr [esp + 0xa0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004c4935 | bytes=8424a0 | test byte ptr [eax], ah | data
    - 起点 0x004c4936 | bytes=24a0 | and al, 0xa0 | data
    - 起点 0x004c4937 | bytes=a000000068 | mov al, byte ptr [0x68000000] | data
    - 起点 0x004c4938 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004c4939 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004c493a | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#34 @ file 0x000c91a0 / VA 0x004c91a0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004c9198 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x004c9199 | bytes=4c | dec esp | data
    - 起点 0x004c919a | bytes=2404 | and al, 4 | data
    - 起点 0x004c919b | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x004c919c | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004c919d | bytes=44 | inc esp | data
    - 起点 0x004c919e | bytes=2404 | and al, 4 | data
    - 起点 0x004c919f | bytes=0468 | add al, 0x68 | data
- 命中#35 @ file 0x000f1bc7 / VA 0x004f1bc7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1bbf | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x004f1bc0 | bytes=4c | dec esp | data
    - 起点 0x004f1bc1 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1bc2 | bytes=48 | dec eax | data
    - 起点 0x004f1bc3 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1bc4 | bytes=44 | inc esp | data
    - 起点 0x004f1bc5 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1bc6 | bytes=48 | dec eax | data
- 命中#36 @ file 0x000f1c8a / VA 0x004f1c8a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1c82 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x004f1c83 | bytes=4c | dec esp | data
    - 起点 0x004f1c84 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1c85 | bytes=48 | dec eax | data
    - 起点 0x004f1c86 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1c87 | bytes=44 | inc esp | data
    - 起点 0x004f1c88 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1c89 | bytes=48 | dec eax | data
- 命中#37 @ file 0x000f1e16 / VA 0x004f1e16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1e0e | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x004f1e0f | bytes=4c | dec esp | data
    - 起点 0x004f1e10 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1e11 | bytes=54 | push esp | data
    - 起点 0x004f1e12 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1e13 | bytes=44 | inc esp | data
    - 起点 0x004f1e14 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1e15 | bytes=54 | push esp | data
- 命中#38 @ file 0x000f1eab / VA 0x004f1eab / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1ea3 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x004f1ea4 | bytes=4c | dec esp | data
    - 起点 0x004f1ea5 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1ea6 | bytes=54 | push esp | data
    - 起点 0x004f1ea7 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1ea8 | bytes=44 | inc esp | data
    - 起点 0x004f1ea9 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1eaa | bytes=54 | push esp | data
- 命中#39 @ file 0x000f301f / VA 0x004f301f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x004f3017 | bytes=2478 | and al, 0x78 | data
    - 起点 0x004f3018 | bytes=78e8 | js 0x4f3002 | data
    - 起点 0x004f3019 | bytes=e8327ef4ff | call 0x43ae50 | data
    - 起点 0x004f301a | bytes=327ef4 | xor bh, byte ptr [esi - 0xc] | data
    - 起点 0x004f301b | bytes=7ef4 | jle 0x4f3011 | data
    - 起点 0x004f301c | bytes=f4 | hlt  | data
    - 起点 0x004f301d | bytes=<decode-fail> |   | data
    - 起点 0x004f301e | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#40 @ file 0x000f37eb / VA 0x004f37eb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f37e3 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004f37e4 | bytes=4c | dec esp | data
    - 起点 0x004f37e5 | bytes=240c | and al, 0xc | data
    - 起点 0x004f37e6 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004f37e7 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f37e8 | bytes=44 | inc esp | data
    - 起点 0x004f37e9 | bytes=240c | and al, 0xc | data
    - 起点 0x004f37ea | bytes=0c68 | or al, 0x68 | data
- 命中#41 @ file 0x0012cc95 / VA 0x0052cc95 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052cc8d | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x0052cc8e | bytes=4c | dec esp | data
    - 起点 0x0052cc8f | bytes=2418 | and al, 0x18 | data
    - 起点 0x0052cc90 | bytes=18c7 | sbb bh, al | data
    - 起点 0x0052cc91 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cc92 | bytes=44 | inc esp | data
    - 起点 0x0052cc93 | bytes=2418 | and al, 0x18 | data
    - 起点 0x0052cc94 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#42 @ file 0x0012cd56 / VA 0x0052cd56 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052cd4e | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0052cd4f | bytes=4c | dec esp | data
    - 起点 0x0052cd50 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0052cd51 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0052cd52 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cd53 | bytes=44 | inc esp | data
    - 起点 0x0052cd54 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0052cd55 | bytes=1468 | adc al, 0x68 | data
- 命中#43 @ file 0x0012cf07 / VA 0x0052cf07 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052ceff | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x0052cf00 | bytes=4c | dec esp | data
    - 起点 0x0052cf01 | bytes=242c | and al, 0x2c | data
    - 起点 0x0052cf02 | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x0052cf03 | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cf04 | bytes=44 | inc esp | data
    - 起点 0x0052cf05 | bytes=242c | and al, 0x2c | data
    - 起点 0x0052cf06 | bytes=2c68 | sub al, 0x68 | data
- 命中#44 @ file 0x0012cff2 / VA 0x0052cff2 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0052cfea | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0052cfeb | bytes=00e8 | add al, ch | data
    - 起点 0x0052cfec | bytes=e85fdef0ff | call 0x43ae50 | data
    - 起点 0x0052cfed | bytes=5f | pop edi | data
    - 起点 0x0052cfee | bytes=def0 | fdivrp st(0) | data
    - 起点 0x0052cfef | bytes=<decode-fail> |   | data
    - 起点 0x0052cff0 | bytes=<decode-fail> |   | data
    - 起点 0x0052cff1 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#45 @ file 0x0012d00b / VA 0x0052d00b / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0052d003 | bytes=eb0a | jmp 0x52d00f | data
    - 起点 0x0052d004 | bytes=0abdb0167e00 | or bh, byte ptr [ebp + 0x7e16b0] | data
    - 起点 0x0052d005 | bytes=bdb0167e00 | mov ebp, 0x7e16b0 | data
    - 起点 0x0052d006 | bytes=b016 | mov al, 0x16 | data
    - 起点 0x0052d007 | bytes=16 | push ss | data
    - 起点 0x0052d008 | bytes=7e00 | jle 0x52d00a | data
    - 起点 0x0052d009 | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0052d00a | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#46 @ file 0x0013049b / VA 0x0053049b / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00530493 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00530494 | bytes=74e8 | je 0x53047e | data
    - 起点 0x00530495 | bytes=e8b6a9f0ff | call 0x43ae50 | data
    - 起点 0x00530496 | bytes=b6a9 | mov dh, 0xa9 | data
    - 起点 0x00530497 | bytes=a9f0ffbe68 | test eax, 0x68befff0 | data
    - 起点 0x00530498 | bytes=<decode-fail> |   | data
    - 起点 0x00530499 | bytes=<decode-fail> |   | data
    - 起点 0x0053049a | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#47 @ file 0x00130a78 / VA 0x00530a78 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00530a70 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00530a71 | bytes=4c | dec esp | data
    - 起点 0x00530a72 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530a73 | bytes=10c7 | adc bh, al | data
    - 起点 0x00530a74 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00530a75 | bytes=44 | inc esp | data
    - 起点 0x00530a76 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530a77 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#48 @ file 0x00130b10 / VA 0x00530b10 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00530b08 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00530b09 | bytes=4c | dec esp | data
    - 起点 0x00530b0a | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530b0b | bytes=10c7 | adc bh, al | data
    - 起点 0x00530b0c | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00530b0d | bytes=44 | inc esp | data
    - 起点 0x00530b0e | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530b0f | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#49 @ file 0x00130ba5 / VA 0x00530ba5 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00530b9d | bytes=2474 | and al, 0x74 | data
    - 起点 0x00530b9e | bytes=74e8 | je 0x530b88 | data
    - 起点 0x00530b9f | bytes=e8aca2f0ff | call 0x43ae50 | data
    - 起点 0x00530ba0 | bytes=ac | lodsb al, byte ptr [esi] | data
    - 起点 0x00530ba1 | bytes=a2f0ffbf68 | mov byte ptr [0x68bffff0], al | data
    - 起点 0x00530ba2 | bytes=<decode-fail> |   | data
    - 起点 0x00530ba3 | bytes=<decode-fail> |   | data
    - 起点 0x00530ba4 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#50 @ file 0x0013165f / VA 0x0053165f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00531657 | bytes=8d4c243c | lea ecx, [esp + 0x3c] | data
    - 起点 0x00531658 | bytes=4c | dec esp | data
    - 起点 0x00531659 | bytes=243c | and al, 0x3c | data
    - 起点 0x0053165a | bytes=3cc7 | cmp al, 0xc7 | data
    - 起点 0x0053165b | bytes=c744243c68167e00 | mov dword ptr [esp + 0x3c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0053165c | bytes=44 | inc esp | data
    - 起点 0x0053165d | bytes=243c | and al, 0x3c | data
    - 起点 0x0053165e | bytes=3c68 | cmp al, 0x68 | data
- 命中#51 @ file 0x001317b9 / VA 0x005317b9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005317b1 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x005317b2 | bytes=4c | dec esp | data
    - 起点 0x005317b3 | bytes=2404 | and al, 4 | data
    - 起点 0x005317b4 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x005317b5 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005317b6 | bytes=44 | inc esp | data
    - 起点 0x005317b7 | bytes=2404 | and al, 4 | data
    - 起点 0x005317b8 | bytes=0468 | add al, 0x68 | data
- 命中#52 @ file 0x00131835 / VA 0x00531835 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0053182d | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x0053182e | bytes=4c | dec esp | data
    - 起点 0x0053182f | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531830 | bytes=70c7 | jo 0x5317f9 | data
    - 起点 0x00531831 | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00531832 | bytes=44 | inc esp | data
    - 起点 0x00531833 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531834 | bytes=7068 | jo 0x53189e | data
- 命中#53 @ file 0x0013186e / VA 0x0053186e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00531866 | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00531867 | bytes=4c | dec esp | data
    - 起点 0x00531868 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531869 | bytes=70c7 | jo 0x531832 | data
    - 起点 0x0053186a | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0053186b | bytes=44 | inc esp | data
    - 起点 0x0053186c | bytes=2470 | and al, 0x70 | data
    - 起点 0x0053186d | bytes=7068 | jo 0x5318d7 | data
- 命中#54 @ file 0x00131894 / VA 0x00531894 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0053188c | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0053188d | bytes=4c | dec esp | data
    - 起点 0x0053188e | bytes=2404 | and al, 4 | data
    - 起点 0x0053188f | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x00531890 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00531891 | bytes=44 | inc esp | data
    - 起点 0x00531892 | bytes=2404 | and al, 4 | data
    - 起点 0x00531893 | bytes=0468 | add al, 0x68 | data
- 命中#55 @ file 0x00133edc / VA 0x00533edc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00533ed4 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00533ed5 | bytes=4c | dec esp | data
    - 起点 0x00533ed6 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00533ed7 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00533ed8 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00533ed9 | bytes=44 | inc esp | data
    - 起点 0x00533eda | bytes=2468 | and al, 0x68 | data
    - 起点 0x00533edb | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#56 @ file 0x00133f29 / VA 0x00533f29 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov [reg/mem],imm(c6/c7=0xc7)`, `mov [reg/mem],imm(other-opcode)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00533f21 | bytes=8d4c2464 | lea ecx, [esp + 0x64] | data
    - 起点 0x00533f22 | bytes=4c | dec esp | data
    - 起点 0x00533f23 | bytes=2464 | and al, 0x64 | data
    - 起点 0x00533f24 | bytes=64c744246468167e00 | mov dword ptr fs:[esp + 0x64], 0x7e1668 | mov [reg/mem],imm(other-opcode)
    - 起点 0x00533f25 | bytes=c744246468167e00 | mov dword ptr [esp + 0x64], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00533f26 | bytes=44 | inc esp | data
    - 起点 0x00533f27 | bytes=2464 | and al, 0x64 | data
    - 起点 0x00533f28 | bytes=6468167e00e8 | push 0xe8007e16 | disasm_ambiguity
- 命中#57 @ file 0x0013512c / VA 0x0053512c / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00535124 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00535125 | bytes=00e8 | add al, ch | data
    - 起点 0x00535126 | bytes=e8255df0ff | call 0x43ae50 | data
    - 起点 0x00535127 | bytes=255df0ffbd | and eax, 0xbdfff05d | data
    - 起点 0x00535128 | bytes=5d | pop ebp | data
    - 起点 0x00535129 | bytes=<decode-fail> |   | data
    - 起点 0x0053512a | bytes=<decode-fail> |   | data
    - 起点 0x0053512b | bytes=bd68167e00 | mov ebp, 0x7e1668 | mov reg,imm
- 命中#58 @ file 0x00135a62 / VA 0x00535a62 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00535a5a | bytes=53 | push ebx | data
    - 起点 0x00535a5b | bytes=004956 | add byte ptr [ecx + 0x56], cl | data
    - 起点 0x00535a5c | bytes=49 | dec ecx | data
    - 起点 0x00535a5d | bytes=56 | push esi | data
    - 起点 0x00535a5e | bytes=53 | push ebx | data
    - 起点 0x00535a5f | bytes=00c7 | add bh, al | data
    - 起点 0x00535a60 | bytes=c70168167e00 | mov dword ptr [ecx], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00535a61 | bytes=016816 | add dword ptr [eax + 0x16], ebp | data
- 命中#59 @ file 0x00135a8c / VA 0x00535a8c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00535a84 | bytes=c853f0ff | enter -0xfad, -1 | data
    - 起点 0x00535a85 | bytes=53 | push ebx | data
    - 起点 0x00535a86 | bytes=f0ff8bcec70668 | lock dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00535a87 | bytes=ff8bcec70668 | dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00535a88 | bytes=8bce | mov ecx, esi | data
    - 起点 0x00535a89 | bytes=ce | into  | data
    - 起点 0x00535a8a | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00535a8b | bytes=06 | push es | data
- 命中#60 @ file 0x00137d62 / VA 0x00537d62 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00537d5a | bytes=00c7 | add bh, al | data
    - 起点 0x00537d5b | bytes=c78424b800000068167e00 | mov dword ptr [esp + 0xb8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00537d5c | bytes=8424b8 | test byte ptr [eax + edi*4], ah | data
    - 起点 0x00537d5d | bytes=24b8 | and al, 0xb8 | data
    - 起点 0x00537d5e | bytes=b800000068 | mov eax, 0x68000000 | data
    - 起点 0x00537d5f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00537d60 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00537d61 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#61 @ file 0x00137db7 / VA 0x00537db7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00537daf | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00537db0 | bytes=4c | dec esp | data
    - 起点 0x00537db1 | bytes=244c | and al, 0x4c | data
    - 起点 0x00537db2 | bytes=4c | dec esp | data
    - 起点 0x00537db3 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00537db4 | bytes=44 | inc esp | data
    - 起点 0x00537db5 | bytes=244c | and al, 0x4c | data
    - 起点 0x00537db6 | bytes=4c | dec esp | data
- 命中#62 @ file 0x00138cab / VA 0x00538cab / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00538ca3 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00538ca4 | bytes=4c | dec esp | data
    - 起点 0x00538ca5 | bytes=2400 | and al, 0 | data
    - 起点 0x00538ca6 | bytes=00c7 | add bh, al | data
    - 起点 0x00538ca7 | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00538ca8 | bytes=44 | inc esp | data
    - 起点 0x00538ca9 | bytes=2400 | and al, 0 | data
    - 起点 0x00538caa | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#63 @ file 0x00138d24 / VA 0x00538d24 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00538d1c | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00538d1d | bytes=4c | dec esp | data
    - 起点 0x00538d1e | bytes=2400 | and al, 0 | data
    - 起点 0x00538d1f | bytes=00c7 | add bh, al | data
    - 起点 0x00538d20 | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00538d21 | bytes=44 | inc esp | data
    - 起点 0x00538d22 | bytes=2400 | and al, 0 | data
    - 起点 0x00538d23 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#64 @ file 0x00138f48 / VA 0x00538f48 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00538f40 | bytes=1200 | adc al, byte ptr [eax] | data
    - 起点 0x00538f41 | bytes=00c6 | add dh, al | data
    - 起点 0x00538f42 | bytes=c644241300 | mov byte ptr [esp + 0x13], 0 | data
    - 起点 0x00538f43 | bytes=44 | inc esp | data
    - 起点 0x00538f44 | bytes=2413 | and al, 0x13 | data
    - 起点 0x00538f45 | bytes=1300 | adc eax, dword ptr [eax] | data
    - 起点 0x00538f46 | bytes=00bb68167e00 | add byte ptr [ebx + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x00538f47 | bytes=bb68167e00 | mov ebx, 0x7e1668 | mov reg,imm
- 命中#65 @ file 0x001466f7 / VA 0x005466f7 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005466ef | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005466f0 | bytes=00e8 | add al, ch | data
    - 起点 0x005466f1 | bytes=e85a47efff | call 0x43ae50 | data
    - 起点 0x005466f2 | bytes=5a | pop edx | data
    - 起点 0x005466f3 | bytes=47 | inc edi | data
    - 起点 0x005466f4 | bytes=ef | out dx, eax | data
    - 起点 0x005466f5 | bytes=<decode-fail> |   | data
    - 起点 0x005466f6 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#66 @ file 0x00146736 / VA 0x00546736 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0054672e | bytes=7405 | je 0x546735 | data
    - 起点 0x0054672f | bytes=05e9950200 | add eax, 0x295e9 | data
    - 起点 0x00546730 | bytes=e995020000 | jmp 0x5469ca | data
    - 起点 0x00546731 | bytes=95 | xchg ebp, eax | data
    - 起点 0x00546732 | bytes=0200 | add al, byte ptr [eax] | data
    - 起点 0x00546733 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00546734 | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x00546735 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#67 @ file 0x00146cdf / VA 0x00546cdf / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00546cd7 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00546cd8 | bytes=00e8 | add al, ch | data
    - 起点 0x00546cd9 | bytes=e87241efff | call 0x43ae50 | data
    - 起点 0x00546cda | bytes=7241 | jb 0x546d1d | data
    - 起点 0x00546cdb | bytes=41 | inc ecx | data
    - 起点 0x00546cdc | bytes=ef | out dx, eax | data
    - 起点 0x00546cdd | bytes=<decode-fail> |   | data
    - 起点 0x00546cde | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#68 @ file 0x001470f5 / VA 0x005470f5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005470ed | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005470ee | bytes=4c | dec esp | data
    - 起点 0x005470ef | bytes=240c | and al, 0xc | data
    - 起点 0x005470f0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005470f1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005470f2 | bytes=44 | inc esp | data
    - 起点 0x005470f3 | bytes=240c | and al, 0xc | data
    - 起点 0x005470f4 | bytes=0c68 | or al, 0x68 | data
- 命中#69 @ file 0x00159312 / VA 0x00559312 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0055930a | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x0055930b | bytes=4c | dec esp | data
    - 起点 0x0055930c | bytes=2438 | and al, 0x38 | data
    - 起点 0x0055930d | bytes=38c7 | cmp bh, al | data
    - 起点 0x0055930e | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0055930f | bytes=44 | inc esp | data
    - 起点 0x00559310 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00559311 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#70 @ file 0x00159656 / VA 0x00559656 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0055964e | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0055964f | bytes=4c | dec esp | data
    - 起点 0x00559650 | bytes=2408 | and al, 8 | data
    - 起点 0x00559651 | bytes=08c7 | or bh, al | data
    - 起点 0x00559652 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00559653 | bytes=44 | inc esp | data
    - 起点 0x00559654 | bytes=2408 | and al, 8 | data
    - 起点 0x00559655 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#71 @ file 0x0015ce5e / VA 0x0055ce5e / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0055ce56 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0055ce57 | bytes=00bdb0167e00 | add byte ptr [ebp + 0x7e16b0], bh | data
    - 起点 0x0055ce58 | bytes=bdb0167e00 | mov ebp, 0x7e16b0 | data
    - 起点 0x0055ce59 | bytes=b016 | mov al, 0x16 | data
    - 起点 0x0055ce5a | bytes=16 | push ss | data
    - 起点 0x0055ce5b | bytes=7e00 | jle 0x55ce5d | data
    - 起点 0x0055ce5c | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0055ce5d | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#72 @ file 0x001962db / VA 0x005962db / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005962d3 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005962d4 | bytes=4c | dec esp | data
    - 起点 0x005962d5 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005962d6 | bytes=44 | inc esp | data
    - 起点 0x005962d7 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005962d8 | bytes=44 | inc esp | data
    - 起点 0x005962d9 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005962da | bytes=44 | inc esp | data
- 命中#73 @ file 0x001979df / VA 0x005979df / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005979d7 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x005979d8 | bytes=4c | dec esp | data
    - 起点 0x005979d9 | bytes=2450 | and al, 0x50 | data
    - 起点 0x005979da | bytes=50 | push eax | data
    - 起点 0x005979db | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005979dc | bytes=44 | inc esp | data
    - 起点 0x005979dd | bytes=2450 | and al, 0x50 | data
    - 起点 0x005979de | bytes=50 | push eax | data
- 命中#74 @ file 0x00197cdd / VA 0x00597cdd / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597cd5 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597cd6 | bytes=4c | dec esp | data
    - 起点 0x00597cd7 | bytes=244c | and al, 0x4c | data
    - 起点 0x00597cd8 | bytes=4c | dec esp | data
    - 起点 0x00597cd9 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597cda | bytes=44 | inc esp | data
    - 起点 0x00597cdb | bytes=244c | and al, 0x4c | data
    - 起点 0x00597cdc | bytes=4c | dec esp | data
- 命中#75 @ file 0x00197d20 / VA 0x00597d20 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597d18 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597d19 | bytes=4c | dec esp | data
    - 起点 0x00597d1a | bytes=244c | and al, 0x4c | data
    - 起点 0x00597d1b | bytes=4c | dec esp | data
    - 起点 0x00597d1c | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597d1d | bytes=44 | inc esp | data
    - 起点 0x00597d1e | bytes=244c | and al, 0x4c | data
    - 起点 0x00597d1f | bytes=4c | dec esp | data
- 命中#76 @ file 0x00197f1c / VA 0x00597f1c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597f14 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x00597f15 | bytes=4c | dec esp | data
    - 起点 0x00597f16 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00597f17 | bytes=50 | push eax | data
    - 起点 0x00597f18 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597f19 | bytes=44 | inc esp | data
    - 起点 0x00597f1a | bytes=2450 | and al, 0x50 | data
    - 起点 0x00597f1b | bytes=50 | push eax | data
- 命中#77 @ file 0x00197f60 / VA 0x00597f60 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597f58 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597f59 | bytes=4c | dec esp | data
    - 起点 0x00597f5a | bytes=244c | and al, 0x4c | data
    - 起点 0x00597f5b | bytes=4c | dec esp | data
    - 起点 0x00597f5c | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597f5d | bytes=44 | inc esp | data
    - 起点 0x00597f5e | bytes=244c | and al, 0x4c | data
    - 起点 0x00597f5f | bytes=4c | dec esp | data
- 命中#78 @ file 0x001b3e74 / VA 0x005b3e74 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b3e6c | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x005b3e6d | bytes=4c | dec esp | data
    - 起点 0x005b3e6e | bytes=2438 | and al, 0x38 | data
    - 起点 0x005b3e6f | bytes=38c7 | cmp bh, al | data
    - 起点 0x005b3e70 | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b3e71 | bytes=44 | inc esp | data
    - 起点 0x005b3e72 | bytes=2438 | and al, 0x38 | data
    - 起点 0x005b3e73 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#79 @ file 0x001b4185 / VA 0x005b4185 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b417d | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x005b417e | bytes=4c | dec esp | data
    - 起点 0x005b417f | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4180 | bytes=20c7 | and bh, al | data
    - 起点 0x005b4181 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b4182 | bytes=44 | inc esp | data
    - 起点 0x005b4183 | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4184 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#80 @ file 0x001b424d / VA 0x005b424d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b4245 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x005b4246 | bytes=4c | dec esp | data
    - 起点 0x005b4247 | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4248 | bytes=20c7 | and bh, al | data
    - 起点 0x005b4249 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b424a | bytes=44 | inc esp | data
    - 起点 0x005b424b | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b424c | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#81 @ file 0x001b8bb9 / VA 0x005b8bb9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b8bb1 | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x005b8bb2 | bytes=4c | dec esp | data
    - 起点 0x005b8bb3 | bytes=2418 | and al, 0x18 | data
    - 起点 0x005b8bb4 | bytes=18c7 | sbb bh, al | data
    - 起点 0x005b8bb5 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b8bb6 | bytes=44 | inc esp | data
    - 起点 0x005b8bb7 | bytes=2418 | and al, 0x18 | data
    - 起点 0x005b8bb8 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#82 @ file 0x001b9eb7 / VA 0x005b9eb7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b9eaf | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005b9eb0 | bytes=4c | dec esp | data
    - 起点 0x005b9eb1 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005b9eb2 | bytes=10c7 | adc bh, al | data
    - 起点 0x005b9eb3 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b9eb4 | bytes=44 | inc esp | data
    - 起点 0x005b9eb5 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005b9eb6 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#83 @ file 0x001ba952 / VA 0x005ba952 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ba94a | bytes=00c7 | add bh, al | data
    - 起点 0x005ba94b | bytes=c784240401000068167e00 | mov dword ptr [esp + 0x104], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ba94c | bytes=842404 | test byte ptr [esp + eax], ah | data
    - 起点 0x005ba94d | bytes=2404 | and al, 4 | data
    - 起点 0x005ba94e | bytes=0401 | add al, 1 | data
    - 起点 0x005ba94f | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x005ba950 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005ba951 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#84 @ file 0x001bfb4b / VA 0x005bfb4b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005bfb43 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005bfb44 | bytes=4c | dec esp | data
    - 起点 0x005bfb45 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005bfb46 | bytes=44 | inc esp | data
    - 起点 0x005bfb47 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005bfb48 | bytes=44 | inc esp | data
    - 起点 0x005bfb49 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005bfb4a | bytes=44 | inc esp | data
- 命中#85 @ file 0x001c0707 / VA 0x005c0707 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c06ff | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005c0700 | bytes=4c | dec esp | data
    - 起点 0x005c0701 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0702 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005c0703 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c0704 | bytes=44 | inc esp | data
    - 起点 0x005c0705 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0706 | bytes=1468 | adc al, 0x68 | data
- 命中#86 @ file 0x001c0773 / VA 0x005c0773 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c076b | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005c076c | bytes=4c | dec esp | data
    - 起点 0x005c076d | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c076e | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005c076f | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c0770 | bytes=44 | inc esp | data
    - 起点 0x005c0771 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0772 | bytes=1468 | adc al, 0x68 | data
- 命中#87 @ file 0x001c13b8 / VA 0x005c13b8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c13b0 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005c13b1 | bytes=4c | dec esp | data
    - 起点 0x005c13b2 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005c13b3 | bytes=44 | inc esp | data
    - 起点 0x005c13b4 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c13b5 | bytes=44 | inc esp | data
    - 起点 0x005c13b6 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005c13b7 | bytes=44 | inc esp | data
- 命中#88 @ file 0x001c1451 / VA 0x005c1451 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c1449 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005c144a | bytes=4c | dec esp | data
    - 起点 0x005c144b | bytes=244c | and al, 0x4c | data
    - 起点 0x005c144c | bytes=4c | dec esp | data
    - 起点 0x005c144d | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c144e | bytes=44 | inc esp | data
    - 起点 0x005c144f | bytes=244c | and al, 0x4c | data
    - 起点 0x005c1450 | bytes=4c | dec esp | data
- 命中#89 @ file 0x001cb5e8 / VA 0x005cb5e8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cb5e0 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005cb5e1 | bytes=4c | dec esp | data
    - 起点 0x005cb5e2 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb5e3 | bytes=08c7 | or bh, al | data
    - 起点 0x005cb5e4 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cb5e5 | bytes=44 | inc esp | data
    - 起点 0x005cb5e6 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb5e7 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#90 @ file 0x001cb6a4 / VA 0x005cb6a4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cb69c | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005cb69d | bytes=4c | dec esp | data
    - 起点 0x005cb69e | bytes=2408 | and al, 8 | data
    - 起点 0x005cb69f | bytes=08c7 | or bh, al | data
    - 起点 0x005cb6a0 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cb6a1 | bytes=44 | inc esp | data
    - 起点 0x005cb6a2 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb6a3 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#91 @ file 0x001ccc00 / VA 0x005ccc00 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ccbf8 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005ccbf9 | bytes=4c | dec esp | data
    - 起点 0x005ccbfa | bytes=2410 | and al, 0x10 | data
    - 起点 0x005ccbfb | bytes=10c7 | adc bh, al | data
    - 起点 0x005ccbfc | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ccbfd | bytes=44 | inc esp | data
    - 起点 0x005ccbfe | bytes=2410 | and al, 0x10 | data
    - 起点 0x005ccbff | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#92 @ file 0x001cce15 / VA 0x005cce15 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cce0d | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005cce0e | bytes=4c | dec esp | data
    - 起点 0x005cce0f | bytes=2410 | and al, 0x10 | data
    - 起点 0x005cce10 | bytes=10c7 | adc bh, al | data
    - 起点 0x005cce11 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cce12 | bytes=44 | inc esp | data
    - 起点 0x005cce13 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005cce14 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#93 @ file 0x001ce613 / VA 0x005ce613 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ce60b | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x005ce60c | bytes=4c | dec esp | data
    - 起点 0x005ce60d | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce60e | bytes=28c7 | sub bh, al | data
    - 起点 0x005ce60f | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ce610 | bytes=44 | inc esp | data
    - 起点 0x005ce611 | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce612 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#94 @ file 0x001ce784 / VA 0x005ce784 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ce77c | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x005ce77d | bytes=4c | dec esp | data
    - 起点 0x005ce77e | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce77f | bytes=28c7 | sub bh, al | data
    - 起点 0x005ce780 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ce781 | bytes=44 | inc esp | data
    - 起点 0x005ce782 | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce783 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#95 @ file 0x001cf0c3 / VA 0x005cf0c3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf0bb | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf0bc | bytes=4c | dec esp | data
    - 起点 0x005cf0bd | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf0be | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf0bf | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf0c0 | bytes=44 | inc esp | data
    - 起点 0x005cf0c1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf0c2 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#96 @ file 0x001cf3c5 / VA 0x005cf3c5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf3bd | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf3be | bytes=4c | dec esp | data
    - 起点 0x005cf3bf | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf3c0 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf3c1 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf3c2 | bytes=44 | inc esp | data
    - 起点 0x005cf3c3 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf3c4 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#97 @ file 0x001cf5d4 / VA 0x005cf5d4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf5cc | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf5cd | bytes=4c | dec esp | data
    - 起点 0x005cf5ce | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf5cf | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf5d0 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf5d1 | bytes=44 | inc esp | data
    - 起点 0x005cf5d2 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf5d3 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#98 @ file 0x001d305e / VA 0x005d305e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d3056 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d3057 | bytes=4c | dec esp | data
    - 起点 0x005d3058 | bytes=240c | and al, 0xc | data
    - 起点 0x005d3059 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d305a | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d305b | bytes=44 | inc esp | data
    - 起点 0x005d305c | bytes=240c | and al, 0xc | data
    - 起点 0x005d305d | bytes=0c68 | or al, 0x68 | data
- 命中#99 @ file 0x001d30a5 / VA 0x005d30a5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d309d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d309e | bytes=4c | dec esp | data
    - 起点 0x005d309f | bytes=240c | and al, 0xc | data
    - 起点 0x005d30a0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d30a1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d30a2 | bytes=44 | inc esp | data
    - 起点 0x005d30a3 | bytes=240c | and al, 0xc | data
    - 起点 0x005d30a4 | bytes=0c68 | or al, 0x68 | data
- 命中#100 @ file 0x001d5c74 / VA 0x005d5c74 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d5c6c | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005d5c6d | bytes=4c | dec esp | data
    - 起点 0x005d5c6e | bytes=2410 | and al, 0x10 | data
    - 起点 0x005d5c6f | bytes=10c7 | adc bh, al | data
    - 起点 0x005d5c70 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d5c71 | bytes=44 | inc esp | data
    - 起点 0x005d5c72 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005d5c73 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#101 @ file 0x001d687c / VA 0x005d687c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d6874 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d6875 | bytes=4c | dec esp | data
    - 起点 0x005d6876 | bytes=240c | and al, 0xc | data
    - 起点 0x005d6877 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d6878 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d6879 | bytes=44 | inc esp | data
    - 起点 0x005d687a | bytes=240c | and al, 0xc | data
    - 起点 0x005d687b | bytes=0c68 | or al, 0x68 | data
- 命中#102 @ file 0x001d7cb7 / VA 0x005d7cb7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d7caf | bytes=00c7 | add bh, al | data
    - 起点 0x005d7cb0 | bytes=c78424b000000068167e00 | mov dword ptr [esp + 0xb0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d7cb1 | bytes=8424b0 | test byte ptr [eax + esi*4], ah | data
    - 起点 0x005d7cb2 | bytes=24b0 | and al, 0xb0 | data
    - 起点 0x005d7cb3 | bytes=b000 | mov al, 0 | data
    - 起点 0x005d7cb4 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005d7cb5 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005d7cb6 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#103 @ file 0x001e53c5 / VA 0x005e53c5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e53bd | bytes=00c7 | add bh, al | data
    - 起点 0x005e53be | bytes=c78424fc00000068167e00 | mov dword ptr [esp + 0xfc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e53bf | bytes=8424fc | test byte ptr [esp + edi*8], ah | data
    - 起点 0x005e53c0 | bytes=24fc | and al, 0xfc | data
    - 起点 0x005e53c1 | bytes=fc | cld  | data
    - 起点 0x005e53c2 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005e53c3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005e53c4 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#104 @ file 0x001e6616 / VA 0x005e6616 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e660e | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005e660f | bytes=4c | dec esp | data
    - 起点 0x005e6610 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e6611 | bytes=4c | dec esp | data
    - 起点 0x005e6612 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e6613 | bytes=44 | inc esp | data
    - 起点 0x005e6614 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e6615 | bytes=4c | dec esp | data
- 命中#105 @ file 0x001e66b8 / VA 0x005e66b8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e66b0 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005e66b1 | bytes=4c | dec esp | data
    - 起点 0x005e66b2 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e66b3 | bytes=4c | dec esp | data
    - 起点 0x005e66b4 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e66b5 | bytes=44 | inc esp | data
    - 起点 0x005e66b6 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e66b7 | bytes=4c | dec esp | data
- 命中#106 @ file 0x001e7883 / VA 0x005e7883 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e787b | bytes=8d4c2440 | lea ecx, [esp + 0x40] | data
    - 起点 0x005e787c | bytes=4c | dec esp | data
    - 起点 0x005e787d | bytes=2440 | and al, 0x40 | data
    - 起点 0x005e787e | bytes=40 | inc eax | data
    - 起点 0x005e787f | bytes=c744244068167e00 | mov dword ptr [esp + 0x40], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e7880 | bytes=44 | inc esp | data
    - 起点 0x005e7881 | bytes=2440 | and al, 0x40 | data
    - 起点 0x005e7882 | bytes=40 | inc eax | data
- 命中#107 @ file 0x001e7c6f / VA 0x005e7c6f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e7c67 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005e7c68 | bytes=4c | dec esp | data
    - 起点 0x005e7c69 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005e7c6a | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005e7c6b | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e7c6c | bytes=44 | inc esp | data
    - 起点 0x005e7c6d | bytes=2414 | and al, 0x14 | data
    - 起点 0x005e7c6e | bytes=1468 | adc al, 0x68 | data
- 命中#108 @ file 0x001e7e58 / VA 0x005e7e58 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005e7e50 | bytes=247c | and al, 0x7c | data
    - 起点 0x005e7e51 | bytes=7ce8 | jl 0x5e7e3b | data
    - 起点 0x005e7e52 | bytes=e8f92fe5ff | call 0x43ae50 | data
    - 起点 0x005e7e53 | bytes=f9 | stc  | data
    - 起点 0x005e7e54 | bytes=2f | das  | data
    - 起点 0x005e7e55 | bytes=e5ff | in eax, 0xff | data
    - 起点 0x005e7e56 | bytes=<decode-fail> |   | data
    - 起点 0x005e7e57 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#109 @ file 0x001f7b3d / VA 0x005f7b3d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f7b35 | bytes=17 | pop ss | data
    - 起点 0x005f7b36 | bytes=33e4 | xor esp, esp | data
    - 起点 0x005f7b37 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7b38 | bytes=ffc7 | inc edi | data
    - 起点 0x005f7b39 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f7b3a | bytes=44 | inc esp | data
    - 起点 0x005f7b3b | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7b3c | bytes=1468 | adc al, 0x68 | data
- 命中#110 @ file 0x001f7cc1 / VA 0x005f7cc1 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7cb9 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7cba | bytes=00e8 | add al, ch | data
    - 起点 0x005f7cbb | bytes=e89031e4ff | call 0x43ae50 | data
    - 起点 0x005f7cbc | bytes=90 | nop  | data
    - 起点 0x005f7cbd | bytes=31e4 | xor esp, esp | data
    - 起点 0x005f7cbe | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7cbf | bytes=<decode-fail> |   | data
    - 起点 0x005f7cc0 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#111 @ file 0x001f7d69 / VA 0x005f7d69 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7d61 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7d62 | bytes=00e8 | add al, ch | data
    - 起点 0x005f7d63 | bytes=e8e830e4ff | call 0x43ae50 | data
    - 起点 0x005f7d64 | bytes=e830e4ffbe | call 0xbf5f6199 | data
    - 起点 0x005f7d65 | bytes=30e4 | xor ah, ah | data
    - 起点 0x005f7d66 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7d67 | bytes=<decode-fail> |   | data
    - 起点 0x005f7d68 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#112 @ file 0x001f7e61 / VA 0x005f7e61 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f7e59 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f7e5a | bytes=4c | dec esp | data
    - 起点 0x005f7e5b | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7e5c | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f7e5d | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f7e5e | bytes=44 | inc esp | data
    - 起点 0x005f7e5f | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7e60 | bytes=1468 | adc al, 0x68 | data
- 命中#113 @ file 0x001f7f9f / VA 0x005f7f9f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7f97 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7f98 | bytes=00e8 | add al, ch | data
    - 起点 0x005f7f99 | bytes=e8b22ee4ff | call 0x43ae50 | data
    - 起点 0x005f7f9a | bytes=b22e | mov dl, 0x2e | data
    - 起点 0x005f7f9b | bytes=2ee4ff | in al, 0xff | data
    - 起点 0x005f7f9c | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7f9d | bytes=<decode-fail> |   | data
    - 起点 0x005f7f9e | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#114 @ file 0x001f803b / VA 0x005f803b / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f8033 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8034 | bytes=00e8 | add al, ch | data
    - 起点 0x005f8035 | bytes=e8162ee4ff | call 0x43ae50 | data
    - 起点 0x005f8036 | bytes=16 | push ss | data
    - 起点 0x005f8037 | bytes=2ee4ff | in al, 0xff | data
    - 起点 0x005f8038 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f8039 | bytes=<decode-fail> |   | data
    - 起点 0x005f803a | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#115 @ file 0x001f8267 / VA 0x005f8267 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f825f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8260 | bytes=4c | dec esp | data
    - 起点 0x005f8261 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8262 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8263 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8264 | bytes=44 | inc esp | data
    - 起点 0x005f8265 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8266 | bytes=1468 | adc al, 0x68 | data
- 命中#116 @ file 0x001f8451 / VA 0x005f8451 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8449 | bytes=00c7 | add bh, al | data
    - 起点 0x005f844a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f844b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f844c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f844d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f844e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f844f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8450 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#117 @ file 0x001f8477 / VA 0x005f8477 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f846f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8470 | bytes=4c | dec esp | data
    - 起点 0x005f8471 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8472 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8473 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8474 | bytes=44 | inc esp | data
    - 起点 0x005f8475 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8476 | bytes=1468 | adc al, 0x68 | data
- 命中#118 @ file 0x001f8611 / VA 0x005f8611 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8609 | bytes=00c7 | add bh, al | data
    - 起点 0x005f860a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f860b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f860c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f860d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f860e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f860f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8610 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#119 @ file 0x001f8633 / VA 0x005f8633 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f862b | bytes=2128 | and dword ptr [eax], ebp | data
    - 起点 0x005f862c | bytes=28e4 | sub ah, ah | data
    - 起点 0x005f862d | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f862e | bytes=ffc7 | inc edi | data
    - 起点 0x005f862f | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8630 | bytes=44 | inc esp | data
    - 起点 0x005f8631 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8632 | bytes=1468 | adc al, 0x68 | data
- 命中#120 @ file 0x001f8815 / VA 0x005f8815 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f880d | bytes=00c7 | add bh, al | data
    - 起点 0x005f880e | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f880f | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f8810 | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f8811 | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f8812 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8813 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8814 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#121 @ file 0x001f8837 / VA 0x005f8837 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f882f | bytes=1d26e4ffc7 | sbb eax, 0xc7ffe426 | data
    - 起点 0x005f8830 | bytes=26e4ff | in al, 0xff | data
    - 起点 0x005f8831 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f8832 | bytes=ffc7 | inc edi | data
    - 起点 0x005f8833 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8834 | bytes=44 | inc esp | data
    - 起点 0x005f8835 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8836 | bytes=1468 | adc al, 0x68 | data
- 命中#122 @ file 0x001f8a31 / VA 0x005f8a31 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8a29 | bytes=00c7 | add bh, al | data
    - 起点 0x005f8a2a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8a2b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f8a2c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f8a2d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f8a2e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8a2f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8a30 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#123 @ file 0x001f8a57 / VA 0x005f8a57 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8a4f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8a50 | bytes=4c | dec esp | data
    - 起点 0x005f8a51 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8a52 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8a53 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8a54 | bytes=44 | inc esp | data
    - 起点 0x005f8a55 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8a56 | bytes=1468 | adc al, 0x68 | data
- 命中#124 @ file 0x001f8cc7 / VA 0x005f8cc7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8cbf | bytes=00c7 | add bh, al | data
    - 起点 0x005f8cc0 | bytes=c78424f001000068167e00 | mov dword ptr [esp + 0x1f0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8cc1 | bytes=8424f0 | test byte ptr [eax + esi*8], ah | data
    - 起点 0x005f8cc2 | bytes=24f0 | and al, 0xf0 | data
    - 起点 0x005f8cc3 | bytes=f00100 | lock add dword ptr [eax], eax | data
    - 起点 0x005f8cc4 | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x005f8cc5 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8cc6 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#125 @ file 0x001f8e89 / VA 0x005f8e89 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8e81 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005f8e82 | bytes=4c | dec esp | data
    - 起点 0x005f8e83 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8e84 | bytes=10c7 | adc bh, al | data
    - 起点 0x005f8e85 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8e86 | bytes=44 | inc esp | data
    - 起点 0x005f8e87 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8e88 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#126 @ file 0x001f8ff3 / VA 0x005f8ff3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8feb | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005f8fec | bytes=4c | dec esp | data
    - 起点 0x005f8fed | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8fee | bytes=10c7 | adc bh, al | data
    - 起点 0x005f8fef | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8ff0 | bytes=44 | inc esp | data
    - 起点 0x005f8ff1 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8ff2 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#127 @ file 0x001f9019 / VA 0x005f9019 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f9011 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f9012 | bytes=00e8 | add al, ch | data
    - 起点 0x005f9013 | bytes=e8381ee4ff | call 0x43ae50 | data
    - 起点 0x005f9014 | bytes=381e | cmp byte ptr [esi], bl | data
    - 起点 0x005f9015 | bytes=1e | push ds | data
    - 起点 0x005f9016 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f9017 | bytes=<decode-fail> |   | data
    - 起点 0x005f9018 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#128 @ file 0x001fb034 / VA 0x005fb034 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005fb02c | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x005fb02d | bytes=4c | dec esp | data
    - 起点 0x005fb02e | bytes=2404 | and al, 4 | data
    - 起点 0x005fb02f | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x005fb030 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005fb031 | bytes=44 | inc esp | data
    - 起点 0x005fb032 | bytes=2404 | and al, 4 | data
    - 起点 0x005fb033 | bytes=0468 | add al, 0x68 | data
- 命中#129 @ file 0x001fba6b / VA 0x005fba6b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005fba63 | bytes=8d4c241c | lea ecx, [esp + 0x1c] | data
    - 起点 0x005fba64 | bytes=4c | dec esp | data
    - 起点 0x005fba65 | bytes=241c | and al, 0x1c | data
    - 起点 0x005fba66 | bytes=1cc7 | sbb al, 0xc7 | data
    - 起点 0x005fba67 | bytes=c744241c68167e00 | mov dword ptr [esp + 0x1c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005fba68 | bytes=44 | inc esp | data
    - 起点 0x005fba69 | bytes=241c | and al, 0x1c | data
    - 起点 0x005fba6a | bytes=1c68 | sbb al, 0x68 | data
- 命中#130 @ file 0x001feee1 / VA 0x005feee1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005feed9 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005feeda | bytes=4c | dec esp | data
    - 起点 0x005feedb | bytes=2408 | and al, 8 | data
    - 起点 0x005feedc | bytes=08c7 | or bh, al | data
    - 起点 0x005feedd | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005feede | bytes=44 | inc esp | data
    - 起点 0x005feedf | bytes=2408 | and al, 8 | data
    - 起点 0x005feee0 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#131 @ file 0x00241e97 / VA 0x00641e97 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00641e8f | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x00641e90 | bytes=4c | dec esp | data
    - 起点 0x00641e91 | bytes=240c | and al, 0xc | data
    - 起点 0x00641e92 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x00641e93 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00641e94 | bytes=44 | inc esp | data
    - 起点 0x00641e95 | bytes=240c | and al, 0xc | data
    - 起点 0x00641e96 | bytes=0c68 | or al, 0x68 | data
- 命中#132 @ file 0x00241ecc / VA 0x00641ecc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00641ec4 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00641ec5 | bytes=4c | dec esp | data
    - 起点 0x00641ec6 | bytes=2408 | and al, 8 | data
    - 起点 0x00641ec7 | bytes=08c7 | or bh, al | data
    - 起点 0x00641ec8 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00641ec9 | bytes=44 | inc esp | data
    - 起点 0x00641eca | bytes=2408 | and al, 8 | data
    - 起点 0x00641ecb | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#133 @ file 0x00242028 / VA 0x00642028 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00642020 | bytes=8d4c2434 | lea ecx, [esp + 0x34] | data
    - 起点 0x00642021 | bytes=4c | dec esp | data
    - 起点 0x00642022 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642023 | bytes=34c7 | xor al, 0xc7 | data
    - 起点 0x00642024 | bytes=c744243468167e00 | mov dword ptr [esp + 0x34], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00642025 | bytes=44 | inc esp | data
    - 起点 0x00642026 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642027 | bytes=3468 | xor al, 0x68 | data
- 命中#134 @ file 0x00242108 / VA 0x00642108 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00642100 | bytes=8d4c2434 | lea ecx, [esp + 0x34] | data
    - 起点 0x00642101 | bytes=4c | dec esp | data
    - 起点 0x00642102 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642103 | bytes=34c7 | xor al, 0xc7 | data
    - 起点 0x00642104 | bytes=c744243468167e00 | mov dword ptr [esp + 0x34], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00642105 | bytes=44 | inc esp | data
    - 起点 0x00642106 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642107 | bytes=3468 | xor al, 0x68 | data
- 命中#135 @ file 0x0025f6f2 / VA 0x0065f6f2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0065f6ea | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x0065f6eb | bytes=4c | dec esp | data
    - 起点 0x0065f6ec | bytes=2468 | and al, 0x68 | data
    - 起点 0x0065f6ed | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x0065f6ee | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0065f6ef | bytes=44 | inc esp | data
    - 起点 0x0065f6f0 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0065f6f1 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#136 @ file 0x00268bd2 / VA 0x00668bd2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00668bca | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00668bcb | bytes=4c | dec esp | data
    - 起点 0x00668bcc | bytes=2474 | and al, 0x74 | data
    - 起点 0x00668bcd | bytes=74c7 | je 0x668b96 | data
    - 起点 0x00668bce | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00668bcf | bytes=44 | inc esp | data
    - 起点 0x00668bd0 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00668bd1 | bytes=7468 | je 0x668c3b | data
- 命中#137 @ file 0x00279d6d / VA 0x00679d6d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679d65 | bytes=8d4c245c | lea ecx, [esp + 0x5c] | data
    - 起点 0x00679d66 | bytes=4c | dec esp | data
    - 起点 0x00679d67 | bytes=245c | and al, 0x5c | data
    - 起点 0x00679d68 | bytes=5c | pop esp | data
    - 起点 0x00679d69 | bytes=c744245c68167e00 | mov dword ptr [esp + 0x5c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679d6a | bytes=44 | inc esp | data
    - 起点 0x00679d6b | bytes=245c | and al, 0x5c | data
    - 起点 0x00679d6c | bytes=5c | pop esp | data
- 命中#138 @ file 0x00279e7c / VA 0x00679e7c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679e74 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00679e75 | bytes=4c | dec esp | data
    - 起点 0x00679e76 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00679e77 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00679e78 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679e79 | bytes=44 | inc esp | data
    - 起点 0x00679e7a | bytes=2468 | and al, 0x68 | data
    - 起点 0x00679e7b | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#139 @ file 0x00279f33 / VA 0x00679f33 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679f2b | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00679f2c | bytes=4c | dec esp | data
    - 起点 0x00679f2d | bytes=2400 | and al, 0 | data
    - 起点 0x00679f2e | bytes=00c7 | add bh, al | data
    - 起点 0x00679f2f | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679f30 | bytes=44 | inc esp | data
    - 起点 0x00679f31 | bytes=2400 | and al, 0 | data
    - 起点 0x00679f32 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#140 @ file 0x00283ce5 / VA 0x00683ce5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00683cdd | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00683cde | bytes=4c | dec esp | data
    - 起点 0x00683cdf | bytes=2474 | and al, 0x74 | data
    - 起点 0x00683ce0 | bytes=74c7 | je 0x683ca9 | data
    - 起点 0x00683ce1 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00683ce2 | bytes=44 | inc esp | data
    - 起点 0x00683ce3 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00683ce4 | bytes=7468 | je 0x683d4e | data
- 命中#141 @ file 0x002867f7 / VA 0x006867f7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006867ef | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x006867f0 | bytes=4c | dec esp | data
    - 起点 0x006867f1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x006867f2 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x006867f3 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006867f4 | bytes=44 | inc esp | data
    - 起点 0x006867f5 | bytes=2468 | and al, 0x68 | data
    - 起点 0x006867f6 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#142 @ file 0x0028686f / VA 0x0068686f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00686867 | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00686868 | bytes=4c | dec esp | data
    - 起点 0x00686869 | bytes=2470 | and al, 0x70 | data
    - 起点 0x0068686a | bytes=70c7 | jo 0x686833 | data
    - 起点 0x0068686b | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0068686c | bytes=44 | inc esp | data
    - 起点 0x0068686d | bytes=2470 | and al, 0x70 | data
    - 起点 0x0068686e | bytes=7068 | jo 0x6868d8 | data
- 命中#143 @ file 0x002875d2 / VA 0x006875d2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006875ca | bytes=00c7 | add bh, al | data
    - 起点 0x006875cb | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006875cc | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x006875cd | bytes=2484 | and al, 0x84 | data
    - 起点 0x006875ce | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x006875cf | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x006875d0 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x006875d1 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#144 @ file 0x00287905 / VA 0x00687905 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006878fd | bytes=00c7 | add bh, al | data
    - 起点 0x006878fe | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006878ff | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00687900 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00687901 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00687902 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687903 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687904 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#145 @ file 0x00287cb5 / VA 0x00687cb5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687cad | bytes=00c7 | add bh, al | data
    - 起点 0x00687cae | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687caf | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00687cb0 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00687cb1 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00687cb2 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687cb3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687cb4 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#146 @ file 0x00287d68 / VA 0x00687d68 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687d60 | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x00687d61 | bytes=4c | dec esp | data
    - 起点 0x00687d62 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687d63 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x00687d64 | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687d65 | bytes=44 | inc esp | data
    - 起点 0x00687d66 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687d67 | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#147 @ file 0x00287db5 / VA 0x00687db5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687dad | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x00687dae | bytes=4c | dec esp | data
    - 起点 0x00687daf | bytes=246c | and al, 0x6c | data
    - 起点 0x00687db0 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x00687db1 | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687db2 | bytes=44 | inc esp | data
    - 起点 0x00687db3 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687db4 | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#148 @ file 0x0028eb7a / VA 0x0068eb7a / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov [reg/mem],imm(c6/c7=0xc7)`, `mov [reg/mem],imm(other-opcode)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0068eb72 | bytes=8d4c2464 | lea ecx, [esp + 0x64] | data
    - 起点 0x0068eb73 | bytes=4c | dec esp | data
    - 起点 0x0068eb74 | bytes=2464 | and al, 0x64 | data
    - 起点 0x0068eb75 | bytes=64c744246468167e00 | mov dword ptr fs:[esp + 0x64], 0x7e1668 | mov [reg/mem],imm(other-opcode)
    - 起点 0x0068eb76 | bytes=c744246468167e00 | mov dword ptr [esp + 0x64], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0068eb77 | bytes=44 | inc esp | data
    - 起点 0x0068eb78 | bytes=2464 | and al, 0x64 | data
    - 起点 0x0068eb79 | bytes=6468167e00e8 | push 0xe8007e16 | disasm_ambiguity
- 命中#149 @ file 0x00290791 / VA 0x00690791 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690789 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x0069078a | bytes=4c | dec esp | data
    - 起点 0x0069078b | bytes=2400 | and al, 0 | data
    - 起点 0x0069078c | bytes=00c7 | add bh, al | data
    - 起点 0x0069078d | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069078e | bytes=44 | inc esp | data
    - 起点 0x0069078f | bytes=2400 | and al, 0 | data
    - 起点 0x00690790 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#150 @ file 0x00290aaa / VA 0x00690aaa / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690aa2 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00690aa3 | bytes=4c | dec esp | data
    - 起点 0x00690aa4 | bytes=2408 | and al, 8 | data
    - 起点 0x00690aa5 | bytes=08c7 | or bh, al | data
    - 起点 0x00690aa6 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00690aa7 | bytes=44 | inc esp | data
    - 起点 0x00690aa8 | bytes=2408 | and al, 8 | data
    - 起点 0x00690aa9 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#151 @ file 0x00290b7a / VA 0x00690b7a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690b72 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00690b73 | bytes=4c | dec esp | data
    - 起点 0x00690b74 | bytes=2408 | and al, 8 | data
    - 起点 0x00690b75 | bytes=08c7 | or bh, al | data
    - 起点 0x00690b76 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00690b77 | bytes=44 | inc esp | data
    - 起点 0x00690b78 | bytes=2408 | and al, 8 | data
    - 起点 0x00690b79 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#152 @ file 0x002947d3 / VA 0x006947d3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006947cb | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x006947cc | bytes=4c | dec esp | data
    - 起点 0x006947cd | bytes=2444 | and al, 0x44 | data
    - 起点 0x006947ce | bytes=44 | inc esp | data
    - 起点 0x006947cf | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006947d0 | bytes=44 | inc esp | data
    - 起点 0x006947d1 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006947d2 | bytes=44 | inc esp | data
- 命中#153 @ file 0x00294af1 / VA 0x00694af1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00694ae9 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00694aea | bytes=4c | dec esp | data
    - 起点 0x00694aeb | bytes=2444 | and al, 0x44 | data
    - 起点 0x00694aec | bytes=44 | inc esp | data
    - 起点 0x00694aed | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00694aee | bytes=44 | inc esp | data
    - 起点 0x00694aef | bytes=2444 | and al, 0x44 | data
    - 起点 0x00694af0 | bytes=44 | inc esp | data
- 命中#154 @ file 0x002951cb / VA 0x006951cb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006951c3 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x006951c4 | bytes=4c | dec esp | data
    - 起点 0x006951c5 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006951c6 | bytes=44 | inc esp | data
    - 起点 0x006951c7 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006951c8 | bytes=44 | inc esp | data
    - 起点 0x006951c9 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006951ca | bytes=44 | inc esp | data
- 命中#155 @ file 0x002953e6 / VA 0x006953e6 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006953de | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x006953df | bytes=4c | dec esp | data
    - 起点 0x006953e0 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006953e1 | bytes=60 | pushal  | data
    - 起点 0x006953e2 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006953e3 | bytes=44 | inc esp | data
    - 起点 0x006953e4 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006953e5 | bytes=60 | pushal  | data
- 命中#156 @ file 0x00295439 / VA 0x00695439 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00695431 | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x00695432 | bytes=4c | dec esp | data
    - 起点 0x00695433 | bytes=2460 | and al, 0x60 | data
    - 起点 0x00695434 | bytes=60 | pushal  | data
    - 起点 0x00695435 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00695436 | bytes=44 | inc esp | data
    - 起点 0x00695437 | bytes=2460 | and al, 0x60 | data
    - 起点 0x00695438 | bytes=60 | pushal  | data
- 命中#157 @ file 0x002954a7 / VA 0x006954a7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069549f | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x006954a0 | bytes=4c | dec esp | data
    - 起点 0x006954a1 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006954a2 | bytes=60 | pushal  | data
    - 起点 0x006954a3 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006954a4 | bytes=44 | inc esp | data
    - 起点 0x006954a5 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006954a6 | bytes=60 | pushal  | data
- 命中#158 @ file 0x00297a49 / VA 0x00697a49 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00697a41 | bytes=0b34da | or esi, dword ptr [edx + ebx*8] | data
    - 起点 0x00697a42 | bytes=34da | xor al, 0xda | data
    - 起点 0x00697a43 | bytes=<decode-fail> |   | data
    - 起点 0x00697a44 | bytes=ff8bcfc70768 | dec dword ptr [ebx + 0x6807c7cf] | data
    - 起点 0x00697a45 | bytes=8bcf | mov ecx, edi | data
    - 起点 0x00697a46 | bytes=cf | iretd  | data
    - 起点 0x00697a47 | bytes=c70768167e00 | mov dword ptr [edi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00697a48 | bytes=07 | pop es | data
- 命中#159 @ file 0x00298c95 / VA 0x00698c95 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00698c8d | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x00698c8e | bytes=4c | dec esp | data
    - 起点 0x00698c8f | bytes=2418 | and al, 0x18 | data
    - 起点 0x00698c90 | bytes=18c7 | sbb bh, al | data
    - 起点 0x00698c91 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00698c92 | bytes=44 | inc esp | data
    - 起点 0x00698c93 | bytes=2418 | and al, 0x18 | data
    - 起点 0x00698c94 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#160 @ file 0x00299967 / VA 0x00699967 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069995f | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x00699960 | bytes=4c | dec esp | data
    - 起点 0x00699961 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00699962 | bytes=20c7 | and bh, al | data
    - 起点 0x00699963 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00699964 | bytes=44 | inc esp | data
    - 起点 0x00699965 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00699966 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#161 @ file 0x0029a1ce / VA 0x0069a1ce / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069a1c6 | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x0069a1c7 | bytes=4c | dec esp | data
    - 起点 0x0069a1c8 | bytes=246c | and al, 0x6c | data
    - 起点 0x0069a1c9 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x0069a1ca | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069a1cb | bytes=44 | inc esp | data
    - 起点 0x0069a1cc | bytes=246c | and al, 0x6c | data
    - 起点 0x0069a1cd | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#162 @ file 0x0029a95a / VA 0x0069a95a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069a952 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0069a953 | bytes=4c | dec esp | data
    - 起点 0x0069a954 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0069a955 | bytes=50 | push eax | data
    - 起点 0x0069a956 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069a957 | bytes=44 | inc esp | data
    - 起点 0x0069a958 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0069a959 | bytes=50 | push eax | data
- 命中#163 @ file 0x0029e0e5 / VA 0x0069e0e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e0dd | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0069e0de | bytes=4c | dec esp | data
    - 起点 0x0069e0df | bytes=2404 | and al, 4 | data
    - 起点 0x0069e0e0 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x0069e0e1 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e0e2 | bytes=44 | inc esp | data
    - 起点 0x0069e0e3 | bytes=2404 | and al, 4 | data
    - 起点 0x0069e0e4 | bytes=0468 | add al, 0x68 | data
- 命中#164 @ file 0x0029e4e5 / VA 0x0069e4e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e4dd | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0069e4de | bytes=4c | dec esp | data
    - 起点 0x0069e4df | bytes=2408 | and al, 8 | data
    - 起点 0x0069e4e0 | bytes=08c7 | or bh, al | data
    - 起点 0x0069e4e1 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e4e2 | bytes=44 | inc esp | data
    - 起点 0x0069e4e3 | bytes=2408 | and al, 8 | data
    - 起点 0x0069e4e4 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#165 @ file 0x0029e6ef / VA 0x0069e6ef / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e6e7 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0069e6e8 | bytes=4c | dec esp | data
    - 起点 0x0069e6e9 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0069e6ea | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0069e6eb | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e6ec | bytes=44 | inc esp | data
    - 起点 0x0069e6ed | bytes=2414 | and al, 0x14 | data
    - 起点 0x0069e6ee | bytes=1468 | adc al, 0x68 | data
- 命中#166 @ file 0x0029e725 / VA 0x0069e725 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e71d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0069e71e | bytes=4c | dec esp | data
    - 起点 0x0069e71f | bytes=240c | and al, 0xc | data
    - 起点 0x0069e720 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0069e721 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e722 | bytes=44 | inc esp | data
    - 起点 0x0069e723 | bytes=240c | and al, 0xc | data
    - 起点 0x0069e724 | bytes=0c68 | or al, 0x68 | data
- 命中#167 @ file 0x0029e795 / VA 0x0069e795 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e78d | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0069e78e | bytes=4c | dec esp | data
    - 起点 0x0069e78f | bytes=2404 | and al, 4 | data
    - 起点 0x0069e790 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x0069e791 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e792 | bytes=44 | inc esp | data
    - 起点 0x0069e793 | bytes=2404 | and al, 4 | data
    - 起点 0x0069e794 | bytes=0468 | add al, 0x68 | data
- 命中#168 @ file 0x002b5522 / VA 0x006b5522 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006b551a | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x006b551b | bytes=4c | dec esp | data
    - 起点 0x006b551c | bytes=240c | and al, 0xc | data
    - 起点 0x006b551d | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x006b551e | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006b551f | bytes=44 | inc esp | data
    - 起点 0x006b5520 | bytes=240c | and al, 0xc | data
    - 起点 0x006b5521 | bytes=0c68 | or al, 0x68 | data
- 命中#169 @ file 0x002b9d84 / VA 0x006b9d84 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006b9d7c | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x006b9d7d | bytes=4c | dec esp | data
    - 起点 0x006b9d7e | bytes=2448 | and al, 0x48 | data
    - 起点 0x006b9d7f | bytes=48 | dec eax | data
    - 起点 0x006b9d80 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006b9d81 | bytes=44 | inc esp | data
    - 起点 0x006b9d82 | bytes=2448 | and al, 0x48 | data
    - 起点 0x006b9d83 | bytes=48 | dec eax | data
- 命中#170 @ file 0x002ba0fe / VA 0x006ba0fe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006ba0f6 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x006ba0f7 | bytes=4c | dec esp | data
    - 起点 0x006ba0f8 | bytes=2448 | and al, 0x48 | data
    - 起点 0x006ba0f9 | bytes=48 | dec eax | data
    - 起点 0x006ba0fa | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006ba0fb | bytes=44 | inc esp | data
    - 起点 0x006ba0fc | bytes=2448 | and al, 0x48 | data
    - 起点 0x006ba0fd | bytes=48 | dec eax | data
- 命中#171 @ file 0x002c9c02 / VA 0x006c9c02 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006c9bfa | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x006c9bfb | bytes=4c | dec esp | data
    - 起点 0x006c9bfc | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9bfd | bytes=20c7 | and bh, al | data
    - 起点 0x006c9bfe | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006c9bff | bytes=44 | inc esp | data
    - 起点 0x006c9c00 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c01 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#172 @ file 0x002c9c47 / VA 0x006c9c47 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006c9c3f | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x006c9c40 | bytes=4c | dec esp | data
    - 起点 0x006c9c41 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c42 | bytes=20c7 | and bh, al | data
    - 起点 0x006c9c43 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006c9c44 | bytes=44 | inc esp | data
    - 起点 0x006c9c45 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c46 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#173 @ file 0x0031dd5a / VA 0x0071dd5a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0071dd52 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0071dd53 | bytes=4c | dec esp | data
    - 起点 0x0071dd54 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0071dd55 | bytes=10c7 | adc bh, al | data
    - 起点 0x0071dd56 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0071dd57 | bytes=44 | inc esp | data
    - 起点 0x0071dd58 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0071dd59 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#174 @ file 0x00320919 / VA 0x00720919 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00720911 | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x00720912 | bytes=4c | dec esp | data
    - 起点 0x00720913 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00720914 | bytes=38c7 | cmp bh, al | data
    - 起点 0x00720915 | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00720916 | bytes=44 | inc esp | data
    - 起点 0x00720917 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00720918 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#175 @ file 0x0032aefe / VA 0x0072aefe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0072aef6 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0072aef7 | bytes=4c | dec esp | data
    - 起点 0x0072aef8 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0072aef9 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0072aefa | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0072aefb | bytes=44 | inc esp | data
    - 起点 0x0072aefc | bytes=2414 | and al, 0x14 | data
    - 起点 0x0072aefd | bytes=1468 | adc al, 0x68 | data
- 命中#176 @ file 0x003347f8 / VA 0x007347f8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007347f0 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x007347f1 | bytes=4c | dec esp | data
    - 起点 0x007347f2 | bytes=2420 | and al, 0x20 | data
    - 起点 0x007347f3 | bytes=20c7 | and bh, al | data
    - 起点 0x007347f4 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007347f5 | bytes=44 | inc esp | data
    - 起点 0x007347f6 | bytes=2420 | and al, 0x20 | data
    - 起点 0x007347f7 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#177 @ file 0x0033493e / VA 0x0073493e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734936 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x00734937 | bytes=4c | dec esp | data
    - 起点 0x00734938 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00734939 | bytes=20c7 | and bh, al | data
    - 起点 0x0073493a | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0073493b | bytes=44 | inc esp | data
    - 起点 0x0073493c | bytes=2420 | and al, 0x20 | data
    - 起点 0x0073493d | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#178 @ file 0x00334cd0 / VA 0x00734cd0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734cc8 | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x00734cc9 | bytes=4c | dec esp | data
    - 起点 0x00734cca | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734ccb | bytes=28c7 | sub bh, al | data
    - 起点 0x00734ccc | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00734ccd | bytes=44 | inc esp | data
    - 起点 0x00734cce | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734ccf | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#179 @ file 0x00334d0c / VA 0x00734d0c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734d04 | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x00734d05 | bytes=4c | dec esp | data
    - 起点 0x00734d06 | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734d07 | bytes=28c7 | sub bh, al | data
    - 起点 0x00734d08 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00734d09 | bytes=44 | inc esp | data
    - 起点 0x00734d0a | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734d0b | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#180 @ file 0x0034b5fe / VA 0x0074b5fe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0074b5f6 | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x0074b5f7 | bytes=4c | dec esp | data
    - 起点 0x0074b5f8 | bytes=2418 | and al, 0x18 | data
    - 起点 0x0074b5f9 | bytes=18c7 | sbb bh, al | data
    - 起点 0x0074b5fa | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0074b5fb | bytes=44 | inc esp | data
    - 起点 0x0074b5fc | bytes=2418 | and al, 0x18 | data
    - 起点 0x0074b5fd | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#181 @ file 0x00359534 / VA 0x00759534 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0075952c | bytes=2019 | and byte ptr [ecx], bl | data
    - 起点 0x0075952d | bytes=19ce | sbb esi, ecx | data
    - 起点 0x0075952e | bytes=ce | into  | data
    - 起点 0x0075952f | bytes=ff8bcec70668 | dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00759530 | bytes=8bce | mov ecx, esi | data
    - 起点 0x00759531 | bytes=ce | into  | data
    - 起点 0x00759532 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00759533 | bytes=06 | push es | data
- 命中#182 @ file 0x00364af7 / VA 0x00764af7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764aef | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00764af0 | bytes=4c | dec esp | data
    - 起点 0x00764af1 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764af2 | bytes=4c | dec esp | data
    - 起点 0x00764af3 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764af4 | bytes=44 | inc esp | data
    - 起点 0x00764af5 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764af6 | bytes=4c | dec esp | data
- 命中#183 @ file 0x00364b13 / VA 0x00764b13 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764b0b | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00764b0c | bytes=4c | dec esp | data
    - 起点 0x00764b0d | bytes=244c | and al, 0x4c | data
    - 起点 0x00764b0e | bytes=4c | dec esp | data
    - 起点 0x00764b0f | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764b10 | bytes=44 | inc esp | data
    - 起点 0x00764b11 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764b12 | bytes=4c | dec esp | data
- 命中#184 @ file 0x00364f12 / VA 0x00764f12 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764f0a | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00764f0b | bytes=4c | dec esp | data
    - 起点 0x00764f0c | bytes=2474 | and al, 0x74 | data
    - 起点 0x00764f0d | bytes=74c7 | je 0x764ed6 | data
    - 起点 0x00764f0e | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764f0f | bytes=44 | inc esp | data
    - 起点 0x00764f10 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00764f11 | bytes=7468 | je 0x764f7b | data
- 命中#185 @ file 0x003650ed / VA 0x007650ed / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007650e5 | bytes=8d4c2458 | lea ecx, [esp + 0x58] | data
    - 起点 0x007650e6 | bytes=4c | dec esp | data
    - 起点 0x007650e7 | bytes=2458 | and al, 0x58 | data
    - 起点 0x007650e8 | bytes=58 | pop eax | data
    - 起点 0x007650e9 | bytes=c744245868167e00 | mov dword ptr [esp + 0x58], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007650ea | bytes=44 | inc esp | data
    - 起点 0x007650eb | bytes=2458 | and al, 0x58 | data
    - 起点 0x007650ec | bytes=58 | pop eax | data
- 命中#186 @ file 0x003651a2 / VA 0x007651a2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076519a | bytes=00c7 | add bh, al | data
    - 起点 0x0076519b | bytes=c78424b000000068167e00 | mov dword ptr [esp + 0xb0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076519c | bytes=8424b0 | test byte ptr [eax + esi*4], ah | data
    - 起点 0x0076519d | bytes=24b0 | and al, 0xb0 | data
    - 起点 0x0076519e | bytes=b000 | mov al, 0 | data
    - 起点 0x0076519f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x007651a0 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x007651a1 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#187 @ file 0x0036529e / VA 0x0076529e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00765296 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00765297 | bytes=4c | dec esp | data
    - 起点 0x00765298 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00765299 | bytes=54 | push esp | data
    - 起点 0x0076529a | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076529b | bytes=44 | inc esp | data
    - 起点 0x0076529c | bytes=2454 | and al, 0x54 | data
    - 起点 0x0076529d | bytes=54 | push esp | data
- 命中#188 @ file 0x0036535d / VA 0x0076535d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00765355 | bytes=00c7 | add bh, al | data
    - 起点 0x00765356 | bytes=c78424ac00000068167e00 | mov dword ptr [esp + 0xac], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00765357 | bytes=8424ac | test byte ptr [esp + ebp*4], ah | data
    - 起点 0x00765358 | bytes=24ac | and al, 0xac | data
    - 起点 0x00765359 | bytes=ac | lodsb al, byte ptr [esi] | data
    - 起点 0x0076535a | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0076535b | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0076535c | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#189 @ file 0x003654ed / VA 0x007654ed / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007654e5 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x007654e6 | bytes=4c | dec esp | data
    - 起点 0x007654e7 | bytes=244c | and al, 0x4c | data
    - 起点 0x007654e8 | bytes=4c | dec esp | data
    - 起点 0x007654e9 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007654ea | bytes=44 | inc esp | data
    - 起点 0x007654eb | bytes=244c | and al, 0x4c | data
    - 起点 0x007654ec | bytes=4c | dec esp | data
- 命中#190 @ file 0x00365562 / VA 0x00765562 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076555a | bytes=00c7 | add bh, al | data
    - 起点 0x0076555b | bytes=c78424a400000068167e00 | mov dword ptr [esp + 0xa4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076555c | bytes=8424a4 | test byte ptr [esp], ah | data
    - 起点 0x0076555d | bytes=24a4 | and al, 0xa4 | data
    - 起点 0x0076555e | bytes=a4 | movsb byte ptr es:[edi], byte ptr [esi] | data
    - 起点 0x0076555f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00765560 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00765561 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#191 @ file 0x003655ee / VA 0x007655ee / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007655e6 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x007655e7 | bytes=4c | dec esp | data
    - 起点 0x007655e8 | bytes=2400 | and al, 0 | data
    - 起点 0x007655e9 | bytes=00c7 | add bh, al | data
    - 起点 0x007655ea | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007655eb | bytes=44 | inc esp | data
    - 起点 0x007655ec | bytes=2400 | and al, 0 | data
    - 起点 0x007655ed | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#192 @ file 0x00368f16 / VA 0x00768f16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00768f0e | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00768f0f | bytes=4c | dec esp | data
    - 起点 0x00768f10 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00768f11 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00768f12 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00768f13 | bytes=44 | inc esp | data
    - 起点 0x00768f14 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00768f15 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#193 @ file 0x00369114 / VA 0x00769114 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076910c | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x0076910d | bytes=4c | dec esp | data
    - 起点 0x0076910e | bytes=242c | and al, 0x2c | data
    - 起点 0x0076910f | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x00769110 | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00769111 | bytes=44 | inc esp | data
    - 起点 0x00769112 | bytes=242c | and al, 0x2c | data
    - 起点 0x00769113 | bytes=2c68 | sub al, 0x68 | data
- 命中#194 @ file 0x0036c6ba / VA 0x0076c6ba / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076c6b2 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x0076c6b3 | bytes=4c | dec esp | data
    - 起点 0x0076c6b4 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0076c6b5 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x0076c6b6 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076c6b7 | bytes=44 | inc esp | data
    - 起点 0x0076c6b8 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0076c6b9 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#195 @ file 0x0036d759 / VA 0x0076d759 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076d751 | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x0076d752 | bytes=4c | dec esp | data
    - 起点 0x0076d753 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0076d754 | bytes=74c7 | je 0x76d71d | data
    - 起点 0x0076d755 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076d756 | bytes=44 | inc esp | data
    - 起点 0x0076d757 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0076d758 | bytes=7468 | je 0x76d7c2 | data
- 命中#196 @ file 0x0036fc3c / VA 0x0076fc3c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076fc34 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0076fc35 | bytes=4c | dec esp | data
    - 起点 0x0076fc36 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fc37 | bytes=10c7 | adc bh, al | data
    - 起点 0x0076fc38 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076fc39 | bytes=44 | inc esp | data
    - 起点 0x0076fc3a | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fc3b | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#197 @ file 0x0036fcfc / VA 0x0076fcfc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076fcf4 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0076fcf5 | bytes=4c | dec esp | data
    - 起点 0x0076fcf6 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fcf7 | bytes=10c7 | adc bh, al | data
    - 起点 0x0076fcf8 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076fcf9 | bytes=44 | inc esp | data
    - 起点 0x0076fcfa | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fcfb | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#198 @ file 0x00378481 / VA 0x00778481 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778479 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x0077847a | bytes=4c | dec esp | data
    - 起点 0x0077847b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077847c | bytes=44 | inc esp | data
    - 起点 0x0077847d | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077847e | bytes=44 | inc esp | data
    - 起点 0x0077847f | bytes=2444 | and al, 0x44 | data
    - 起点 0x00778480 | bytes=44 | inc esp | data
- 命中#199 @ file 0x003789e3 / VA 0x007789e3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007789db | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x007789dc | bytes=4c | dec esp | data
    - 起点 0x007789dd | bytes=2468 | and al, 0x68 | data
    - 起点 0x007789de | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x007789df | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007789e0 | bytes=44 | inc esp | data
    - 起点 0x007789e1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x007789e2 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#200 @ file 0x00378aa6 / VA 0x00778aa6 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778a9e | bytes=00c7 | add bh, al | data
    - 起点 0x00778a9f | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778aa0 | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00778aa1 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00778aa2 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00778aa3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778aa4 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778aa5 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#201 @ file 0x00378b8a / VA 0x00778b8a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778b82 | bytes=00c7 | add bh, al | data
    - 起点 0x00778b83 | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778b84 | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00778b85 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00778b86 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00778b87 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778b88 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778b89 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#202 @ file 0x00378f16 / VA 0x00778f16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778f0e | bytes=00c7 | add bh, al | data
    - 起点 0x00778f0f | bytes=c784248800000068167e00 | mov dword ptr [esp + 0x88], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778f10 | bytes=842488 | test byte ptr [eax + ecx*4], ah | data
    - 起点 0x00778f11 | bytes=2488 | and al, 0x88 | data
    - 起点 0x00778f12 | bytes=8800 | mov byte ptr [eax], al | data
    - 起点 0x00778f13 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778f14 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778f15 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#203 @ file 0x0037975d / VA 0x0077975d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779755 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779756 | bytes=4c | dec esp | data
    - 起点 0x00779757 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779758 | bytes=44 | inc esp | data
    - 起点 0x00779759 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077975a | bytes=44 | inc esp | data
    - 起点 0x0077975b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077975c | bytes=44 | inc esp | data
- 命中#204 @ file 0x00379813 / VA 0x00779813 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077980b | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x0077980c | bytes=4c | dec esp | data
    - 起点 0x0077980d | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077980e | bytes=44 | inc esp | data
    - 起点 0x0077980f | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779810 | bytes=44 | inc esp | data
    - 起点 0x00779811 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779812 | bytes=44 | inc esp | data
- 命中#205 @ file 0x0037992d / VA 0x0077992d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779925 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x00779926 | bytes=4c | dec esp | data
    - 起点 0x00779927 | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779928 | bytes=48 | dec eax | data
    - 起点 0x00779929 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077992a | bytes=44 | inc esp | data
    - 起点 0x0077992b | bytes=2448 | and al, 0x48 | data
    - 起点 0x0077992c | bytes=48 | dec eax | data
- 命中#206 @ file 0x0037996d / VA 0x0077996d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779965 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779966 | bytes=4c | dec esp | data
    - 起点 0x00779967 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779968 | bytes=44 | inc esp | data
    - 起点 0x00779969 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077996a | bytes=44 | inc esp | data
    - 起点 0x0077996b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077996c | bytes=44 | inc esp | data
- 命中#207 @ file 0x00379a23 / VA 0x00779a23 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779a1b | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779a1c | bytes=4c | dec esp | data
    - 起点 0x00779a1d | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779a1e | bytes=44 | inc esp | data
    - 起点 0x00779a1f | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779a20 | bytes=44 | inc esp | data
    - 起点 0x00779a21 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779a22 | bytes=44 | inc esp | data
- 命中#208 @ file 0x00379b3d / VA 0x00779b3d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779b35 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x00779b36 | bytes=4c | dec esp | data
    - 起点 0x00779b37 | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779b38 | bytes=48 | dec eax | data
    - 起点 0x00779b39 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779b3a | bytes=44 | inc esp | data
    - 起点 0x00779b3b | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779b3c | bytes=48 | dec eax | data
- 命中#209 @ file 0x00379c7a / VA 0x00779c7a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779c72 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00779c73 | bytes=4c | dec esp | data
    - 起点 0x00779c74 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779c75 | bytes=54 | push esp | data
    - 起点 0x00779c76 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779c77 | bytes=44 | inc esp | data
    - 起点 0x00779c78 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779c79 | bytes=54 | push esp | data
- 命中#210 @ file 0x00379dbb / VA 0x00779dbb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779db3 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x00779db4 | bytes=4c | dec esp | data
    - 起点 0x00779db5 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00779db6 | bytes=50 | push eax | data
    - 起点 0x00779db7 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779db8 | bytes=44 | inc esp | data
    - 起点 0x00779db9 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00779dba | bytes=50 | push eax | data
- 命中#211 @ file 0x00379efa / VA 0x00779efa / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779ef2 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00779ef3 | bytes=4c | dec esp | data
    - 起点 0x00779ef4 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779ef5 | bytes=54 | push esp | data
    - 起点 0x00779ef6 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779ef7 | bytes=44 | inc esp | data
    - 起点 0x00779ef8 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779ef9 | bytes=54 | push esp | data
- 命中#212 @ file 0x0037a03b / VA 0x0077a03b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077a033 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0077a034 | bytes=4c | dec esp | data
    - 起点 0x0077a035 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0077a036 | bytes=50 | push eax | data
    - 起点 0x0077a037 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077a038 | bytes=44 | inc esp | data
    - 起点 0x0077a039 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0077a03a | bytes=50 | push eax | data
- 命中#213 @ file 0x0037a47b / VA 0x0077a47b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077a473 | bytes=8d4c245c | lea ecx, [esp + 0x5c] | data
    - 起点 0x0077a474 | bytes=4c | dec esp | data
    - 起点 0x0077a475 | bytes=245c | and al, 0x5c | data
    - 起点 0x0077a476 | bytes=5c | pop esp | data
    - 起点 0x0077a477 | bytes=c744245c68167e00 | mov dword ptr [esp + 0x5c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077a478 | bytes=44 | inc esp | data
    - 起点 0x0077a479 | bytes=245c | and al, 0x5c | data
    - 起点 0x0077a47a | bytes=5c | pop esp | data
- 命中#214 @ file 0x003883a0 / VA 0x007883a0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00788398 | bytes=00c7 | add bh, al | data
    - 起点 0x00788399 | bytes=c784240801000068167e00 | mov dword ptr [esp + 0x108], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0078839a | bytes=842408 | test byte ptr [eax + ecx], ah | data
    - 起点 0x0078839b | bytes=2408 | and al, 8 | data
    - 起点 0x0078839c | bytes=0801 | or byte ptr [ecx], al | data
    - 起点 0x0078839d | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x0078839e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0078839f | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#215 @ file 0x003af9e7 / VA 0x007af9e7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007af9df | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x007af9e0 | bytes=4c | dec esp | data
    - 起点 0x007af9e1 | bytes=2428 | and al, 0x28 | data
    - 起点 0x007af9e2 | bytes=28c7 | sub bh, al | data
    - 起点 0x007af9e3 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007af9e4 | bytes=44 | inc esp | data
    - 起点 0x007af9e5 | bytes=2428 | and al, 0x28 | data
    - 起点 0x007af9e6 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#216 @ file 0x003afc9c / VA 0x007afc9c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afc94 | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afc95 | bytes=4c | dec esp | data
    - 起点 0x007afc96 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afc97 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afc98 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afc99 | bytes=44 | inc esp | data
    - 起点 0x007afc9a | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afc9b | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#217 @ file 0x003afd09 / VA 0x007afd09 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afd01 | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afd02 | bytes=4c | dec esp | data
    - 起点 0x007afd03 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd04 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afd05 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afd06 | bytes=44 | inc esp | data
    - 起点 0x007afd07 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd08 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#218 @ file 0x003afd76 / VA 0x007afd76 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afd6e | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afd6f | bytes=4c | dec esp | data
    - 起点 0x007afd70 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd71 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afd72 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afd73 | bytes=44 | inc esp | data
    - 起点 0x007afd74 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd75 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#219 @ file 0x003afea5 / VA 0x007afea5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afe9d | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afe9e | bytes=4c | dec esp | data
    - 起点 0x007afe9f | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afea0 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afea1 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afea2 | bytes=44 | inc esp | data
    - 起点 0x007afea3 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afea4 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#220 @ file 0x003b04eb / VA 0x007b04eb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b04e3 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b04e4 | bytes=4c | dec esp | data
    - 起点 0x007b04e5 | bytes=2408 | and al, 8 | data
    - 起点 0x007b04e6 | bytes=08c7 | or bh, al | data
    - 起点 0x007b04e7 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b04e8 | bytes=44 | inc esp | data
    - 起点 0x007b04e9 | bytes=2408 | and al, 8 | data
    - 起点 0x007b04ea | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#221 @ file 0x003b0534 / VA 0x007b0534 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b052c | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b052d | bytes=4c | dec esp | data
    - 起点 0x007b052e | bytes=2408 | and al, 8 | data
    - 起点 0x007b052f | bytes=08c7 | or bh, al | data
    - 起点 0x007b0530 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b0531 | bytes=44 | inc esp | data
    - 起点 0x007b0532 | bytes=2408 | and al, 8 | data
    - 起点 0x007b0533 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#222 @ file 0x003b057d / VA 0x007b057d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b0575 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b0576 | bytes=4c | dec esp | data
    - 起点 0x007b0577 | bytes=2408 | and al, 8 | data
    - 起点 0x007b0578 | bytes=08c7 | or bh, al | data
    - 起点 0x007b0579 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b057a | bytes=44 | inc esp | data
    - 起点 0x007b057b | bytes=2408 | and al, 8 | data
    - 起点 0x007b057c | bytes=086816 | or byte ptr [eax + 0x16], ch | data

#### `68167e00` target imm=0x007e1668 | 口径=RVA→VA | 映射 VA=0x00be1668 | 全文件命中 222 处

| # | file_off | VA | section | 主分类 | 候选记录数 |
|---:|---:|---:|---|---|---:|
| 1 | 0x000014c8 | 0x004014c8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 2 | 0x00001563 | 0x00401563 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 3 | 0x00001955 | 0x00401955 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 4 | 0x000019bc | 0x004019bc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 5 | 0x00006c83 | 0x00406c83 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 6 | 0x00028d83 | 0x00428d83 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 7 | 0x00028dc9 | 0x00428dc9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 8 | 0x0005f11c | 0x0045f11c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 9 | 0x0005f146 | 0x0045f146 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 10 | 0x0005fb20 | 0x0045fb20 | .text | 反汇编歧义 | 8 |
| 11 | 0x00065a35 | 0x00465a35 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 12 | 0x00065ad5 | 0x00465ad5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 13 | 0x00073ee4 | 0x00473ee4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 14 | 0x00073fa1 | 0x00473fa1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 15 | 0x00079552 | 0x00479552 | .text | 反汇编歧义 | 8 |
| 16 | 0x0007a9e5 | 0x0047a9e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 17 | 0x0007aa12 | 0x0047aa12 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 18 | 0x0007aa3e | 0x0047aa3e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 19 | 0x0009c06f | 0x0049c06f | .text | 反汇编歧义 | 8 |
| 20 | 0x0009c53a | 0x0049c53a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 21 | 0x0009c588 | 0x0049c588 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 22 | 0x0009ca84 | 0x0049ca84 | .text | 反汇编歧义 | 8 |
| 23 | 0x0009d1d5 | 0x0049d1d5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 24 | 0x0009d379 | 0x0049d379 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 25 | 0x0009d443 | 0x0049d443 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 26 | 0x0009d666 | 0x0049d666 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 27 | 0x0009db58 | 0x0049db58 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 28 | 0x0009e396 | 0x0049e396 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 29 | 0x000a3955 | 0x004a3955 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 30 | 0x000a39fc | 0x004a39fc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 31 | 0x000b6c74 | 0x004b6c74 | .text | 反汇编歧义 | 8 |
| 32 | 0x000b9680 | 0x004b9680 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 33 | 0x000c493b | 0x004c493b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 34 | 0x000c91a0 | 0x004c91a0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 35 | 0x000f1bc7 | 0x004f1bc7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 36 | 0x000f1c8a | 0x004f1c8a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 37 | 0x000f1e16 | 0x004f1e16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 38 | 0x000f1eab | 0x004f1eab | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 39 | 0x000f301f | 0x004f301f | .text | 反汇编歧义 | 8 |
| 40 | 0x000f37eb | 0x004f37eb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 41 | 0x0012cc95 | 0x0052cc95 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 42 | 0x0012cd56 | 0x0052cd56 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 43 | 0x0012cf07 | 0x0052cf07 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 44 | 0x0012cff2 | 0x0052cff2 | .text | 反汇编歧义 | 8 |
| 45 | 0x0012d00b | 0x0052d00b | .text | 反汇编歧义 | 8 |
| 46 | 0x0013049b | 0x0053049b | .text | 反汇编歧义 | 8 |
| 47 | 0x00130a78 | 0x00530a78 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 48 | 0x00130b10 | 0x00530b10 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 49 | 0x00130ba5 | 0x00530ba5 | .text | 反汇编歧义 | 8 |
| 50 | 0x0013165f | 0x0053165f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 51 | 0x001317b9 | 0x005317b9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 52 | 0x00131835 | 0x00531835 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 53 | 0x0013186e | 0x0053186e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 54 | 0x00131894 | 0x00531894 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 55 | 0x00133edc | 0x00533edc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 56 | 0x00133f29 | 0x00533f29 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 57 | 0x0013512c | 0x0053512c | .text | 反汇编歧义 | 8 |
| 58 | 0x00135a62 | 0x00535a62 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 59 | 0x00135a8c | 0x00535a8c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 60 | 0x00137d62 | 0x00537d62 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 61 | 0x00137db7 | 0x00537db7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 62 | 0x00138cab | 0x00538cab | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 63 | 0x00138d24 | 0x00538d24 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 64 | 0x00138f48 | 0x00538f48 | .text | 反汇编歧义 | 8 |
| 65 | 0x001466f7 | 0x005466f7 | .text | 反汇编歧义 | 8 |
| 66 | 0x00146736 | 0x00546736 | .text | 反汇编歧义 | 8 |
| 67 | 0x00146cdf | 0x00546cdf | .text | 反汇编歧义 | 8 |
| 68 | 0x001470f5 | 0x005470f5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 69 | 0x00159312 | 0x00559312 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 70 | 0x00159656 | 0x00559656 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 71 | 0x0015ce5e | 0x0055ce5e | .text | 反汇编歧义 | 8 |
| 72 | 0x001962db | 0x005962db | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 73 | 0x001979df | 0x005979df | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 74 | 0x00197cdd | 0x00597cdd | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 75 | 0x00197d20 | 0x00597d20 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 76 | 0x00197f1c | 0x00597f1c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 77 | 0x00197f60 | 0x00597f60 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 78 | 0x001b3e74 | 0x005b3e74 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 79 | 0x001b4185 | 0x005b4185 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 80 | 0x001b424d | 0x005b424d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 81 | 0x001b8bb9 | 0x005b8bb9 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 82 | 0x001b9eb7 | 0x005b9eb7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 83 | 0x001ba952 | 0x005ba952 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 84 | 0x001bfb4b | 0x005bfb4b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 85 | 0x001c0707 | 0x005c0707 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 86 | 0x001c0773 | 0x005c0773 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 87 | 0x001c13b8 | 0x005c13b8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 88 | 0x001c1451 | 0x005c1451 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 89 | 0x001cb5e8 | 0x005cb5e8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 90 | 0x001cb6a4 | 0x005cb6a4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 91 | 0x001ccc00 | 0x005ccc00 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 92 | 0x001cce15 | 0x005cce15 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 93 | 0x001ce613 | 0x005ce613 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 94 | 0x001ce784 | 0x005ce784 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 95 | 0x001cf0c3 | 0x005cf0c3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 96 | 0x001cf3c5 | 0x005cf3c5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 97 | 0x001cf5d4 | 0x005cf5d4 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 98 | 0x001d305e | 0x005d305e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 99 | 0x001d30a5 | 0x005d30a5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 100 | 0x001d5c74 | 0x005d5c74 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 101 | 0x001d687c | 0x005d687c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 102 | 0x001d7cb7 | 0x005d7cb7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 103 | 0x001e53c5 | 0x005e53c5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 104 | 0x001e6616 | 0x005e6616 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 105 | 0x001e66b8 | 0x005e66b8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 106 | 0x001e7883 | 0x005e7883 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 107 | 0x001e7c6f | 0x005e7c6f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 108 | 0x001e7e58 | 0x005e7e58 | .text | 反汇编歧义 | 8 |
| 109 | 0x001f7b3d | 0x005f7b3d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 110 | 0x001f7cc1 | 0x005f7cc1 | .text | 反汇编歧义 | 8 |
| 111 | 0x001f7d69 | 0x005f7d69 | .text | 反汇编歧义 | 8 |
| 112 | 0x001f7e61 | 0x005f7e61 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 113 | 0x001f7f9f | 0x005f7f9f | .text | 反汇编歧义 | 8 |
| 114 | 0x001f803b | 0x005f803b | .text | 反汇编歧义 | 8 |
| 115 | 0x001f8267 | 0x005f8267 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 116 | 0x001f8451 | 0x005f8451 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 117 | 0x001f8477 | 0x005f8477 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 118 | 0x001f8611 | 0x005f8611 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 119 | 0x001f8633 | 0x005f8633 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 120 | 0x001f8815 | 0x005f8815 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 121 | 0x001f8837 | 0x005f8837 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 122 | 0x001f8a31 | 0x005f8a31 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 123 | 0x001f8a57 | 0x005f8a57 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 124 | 0x001f8cc7 | 0x005f8cc7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 125 | 0x001f8e89 | 0x005f8e89 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 126 | 0x001f8ff3 | 0x005f8ff3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 127 | 0x001f9019 | 0x005f9019 | .text | 反汇编歧义 | 8 |
| 128 | 0x001fb034 | 0x005fb034 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 129 | 0x001fba6b | 0x005fba6b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 130 | 0x001feee1 | 0x005feee1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 131 | 0x00241e97 | 0x00641e97 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 132 | 0x00241ecc | 0x00641ecc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 133 | 0x00242028 | 0x00642028 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 134 | 0x00242108 | 0x00642108 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 135 | 0x0025f6f2 | 0x0065f6f2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 136 | 0x00268bd2 | 0x00668bd2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 137 | 0x00279d6d | 0x00679d6d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 138 | 0x00279e7c | 0x00679e7c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 139 | 0x00279f33 | 0x00679f33 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 140 | 0x00283ce5 | 0x00683ce5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 141 | 0x002867f7 | 0x006867f7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 142 | 0x0028686f | 0x0068686f | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 143 | 0x002875d2 | 0x006875d2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 144 | 0x00287905 | 0x00687905 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 145 | 0x00287cb5 | 0x00687cb5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 146 | 0x00287d68 | 0x00687d68 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 147 | 0x00287db5 | 0x00687db5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 148 | 0x0028eb7a | 0x0068eb7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 149 | 0x00290791 | 0x00690791 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 150 | 0x00290aaa | 0x00690aaa | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 151 | 0x00290b7a | 0x00690b7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 152 | 0x002947d3 | 0x006947d3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 153 | 0x00294af1 | 0x00694af1 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 154 | 0x002951cb | 0x006951cb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 155 | 0x002953e6 | 0x006953e6 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 156 | 0x00295439 | 0x00695439 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 157 | 0x002954a7 | 0x006954a7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 158 | 0x00297a49 | 0x00697a49 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 159 | 0x00298c95 | 0x00698c95 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 160 | 0x00299967 | 0x00699967 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 161 | 0x0029a1ce | 0x0069a1ce | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 162 | 0x0029a95a | 0x0069a95a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 163 | 0x0029e0e5 | 0x0069e0e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 164 | 0x0029e4e5 | 0x0069e4e5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 165 | 0x0029e6ef | 0x0069e6ef | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 166 | 0x0029e725 | 0x0069e725 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 167 | 0x0029e795 | 0x0069e795 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 168 | 0x002b5522 | 0x006b5522 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 169 | 0x002b9d84 | 0x006b9d84 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 170 | 0x002ba0fe | 0x006ba0fe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 171 | 0x002c9c02 | 0x006c9c02 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 172 | 0x002c9c47 | 0x006c9c47 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 173 | 0x0031dd5a | 0x0071dd5a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 174 | 0x00320919 | 0x00720919 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 175 | 0x0032aefe | 0x0072aefe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 176 | 0x003347f8 | 0x007347f8 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 177 | 0x0033493e | 0x0073493e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 178 | 0x00334cd0 | 0x00734cd0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 179 | 0x00334d0c | 0x00734d0c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 180 | 0x0034b5fe | 0x0074b5fe | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 181 | 0x00359534 | 0x00759534 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 182 | 0x00364af7 | 0x00764af7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 183 | 0x00364b13 | 0x00764b13 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 184 | 0x00364f12 | 0x00764f12 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 185 | 0x003650ed | 0x007650ed | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 186 | 0x003651a2 | 0x007651a2 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 187 | 0x0036529e | 0x0076529e | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 188 | 0x0036535d | 0x0076535d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 189 | 0x003654ed | 0x007654ed | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 190 | 0x00365562 | 0x00765562 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 191 | 0x003655ee | 0x007655ee | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 192 | 0x00368f16 | 0x00768f16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 193 | 0x00369114 | 0x00769114 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 194 | 0x0036c6ba | 0x0076c6ba | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 195 | 0x0036d759 | 0x0076d759 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 196 | 0x0036fc3c | 0x0076fc3c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 197 | 0x0036fcfc | 0x0076fcfc | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 198 | 0x00378481 | 0x00778481 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 199 | 0x003789e3 | 0x007789e3 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 200 | 0x00378aa6 | 0x00778aa6 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 201 | 0x00378b8a | 0x00778b8a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 202 | 0x00378f16 | 0x00778f16 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 203 | 0x0037975d | 0x0077975d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 204 | 0x00379813 | 0x00779813 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 205 | 0x0037992d | 0x0077992d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 206 | 0x0037996d | 0x0077996d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 207 | 0x00379a23 | 0x00779a23 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 208 | 0x00379b3d | 0x00779b3d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 209 | 0x00379c7a | 0x00779c7a | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 210 | 0x00379dbb | 0x00779dbb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 211 | 0x00379efa | 0x00779efa | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 212 | 0x0037a03b | 0x0077a03b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 213 | 0x0037a47b | 0x0077a47b | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 214 | 0x003883a0 | 0x007883a0 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 215 | 0x003af9e7 | 0x007af9e7 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 216 | 0x003afc9c | 0x007afc9c | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 217 | 0x003afd09 | 0x007afd09 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 218 | 0x003afd76 | 0x007afd76 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 219 | 0x003afea5 | 0x007afea5 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 220 | 0x003b04eb | 0x007b04eb | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 221 | 0x003b0534 | 0x007b0534 | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |
| 222 | 0x003b057d | 0x007b057d | .text | mov [reg/mem],imm(c6/c7=0xc7) | 8 |

- 命中#1 @ file 0x000014c8 / VA 0x004014c8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004014c0 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x004014c1 | bytes=4c | dec esp | data
    - 起点 0x004014c2 | bytes=2420 | and al, 0x20 | data
    - 起点 0x004014c3 | bytes=20c7 | and bh, al | data
    - 起点 0x004014c4 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004014c5 | bytes=44 | inc esp | data
    - 起点 0x004014c6 | bytes=2420 | and al, 0x20 | data
    - 起点 0x004014c7 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#2 @ file 0x00001563 / VA 0x00401563 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0040155b | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x0040155c | bytes=4c | dec esp | data
    - 起点 0x0040155d | bytes=2420 | and al, 0x20 | data
    - 起点 0x0040155e | bytes=20c7 | and bh, al | data
    - 起点 0x0040155f | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00401560 | bytes=44 | inc esp | data
    - 起点 0x00401561 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00401562 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#3 @ file 0x00001955 / VA 0x00401955 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0040194d | bytes=90 | nop  | data
    - 起点 0x0040194e | bytes=90 | nop  | data
    - 起点 0x0040194f | bytes=90 | nop  | data
    - 起点 0x00401950 | bytes=56 | push esi | data
    - 起点 0x00401951 | bytes=8bf1 | mov esi, ecx | data
    - 起点 0x00401952 | bytes=f1 | int1  | data
    - 起点 0x00401953 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00401954 | bytes=06 | push es | data
- 命中#4 @ file 0x000019bc / VA 0x004019bc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004019b4 | bytes=98 | cwde  | data
    - 起点 0x004019b5 | bytes=94 | xchg esp, eax | data
    - 起点 0x004019b6 | bytes=0300 | add eax, dword ptr [eax] | data
    - 起点 0x004019b7 | bytes=008bcec70668 | add byte ptr [ebx + 0x6806c7ce], cl | data
    - 起点 0x004019b8 | bytes=8bce | mov ecx, esi | data
    - 起点 0x004019b9 | bytes=ce | into  | data
    - 起点 0x004019ba | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004019bb | bytes=06 | push es | data
- 命中#5 @ file 0x00006c83 / VA 0x00406c83 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00406c7b | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x00406c7c | bytes=4c | dec esp | data
    - 起点 0x00406c7d | bytes=242c | and al, 0x2c | data
    - 起点 0x00406c7e | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x00406c7f | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00406c80 | bytes=44 | inc esp | data
    - 起点 0x00406c81 | bytes=242c | and al, 0x2c | data
    - 起点 0x00406c82 | bytes=2c68 | sub al, 0x68 | data
- 命中#6 @ file 0x00028d83 / VA 0x00428d83 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00428d7b | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00428d7c | bytes=4c | dec esp | data
    - 起点 0x00428d7d | bytes=2470 | and al, 0x70 | data
    - 起点 0x00428d7e | bytes=70c7 | jo 0x428d47 | data
    - 起点 0x00428d7f | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00428d80 | bytes=44 | inc esp | data
    - 起点 0x00428d81 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00428d82 | bytes=7068 | jo 0x428dec | data
- 命中#7 @ file 0x00028dc9 / VA 0x00428dc9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00428dc1 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x00428dc2 | bytes=4c | dec esp | data
    - 起点 0x00428dc3 | bytes=2404 | and al, 4 | data
    - 起点 0x00428dc4 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x00428dc5 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00428dc6 | bytes=44 | inc esp | data
    - 起点 0x00428dc7 | bytes=2404 | and al, 4 | data
    - 起点 0x00428dc8 | bytes=0468 | add al, 0x68 | data
- 命中#8 @ file 0x0005f11c / VA 0x0045f11c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0045f114 | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x0045f115 | bytes=4c | dec esp | data
    - 起点 0x0045f116 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0045f117 | bytes=74c7 | je 0x45f0e0 | data
    - 起点 0x0045f118 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0045f119 | bytes=44 | inc esp | data
    - 起点 0x0045f11a | bytes=2474 | and al, 0x74 | data
    - 起点 0x0045f11b | bytes=7468 | je 0x45f185 | data
- 命中#9 @ file 0x0005f146 / VA 0x0045f146 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0045f13e | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0045f13f | bytes=4c | dec esp | data
    - 起点 0x0045f140 | bytes=2408 | and al, 8 | data
    - 起点 0x0045f141 | bytes=08c7 | or bh, al | data
    - 起点 0x0045f142 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0045f143 | bytes=44 | inc esp | data
    - 起点 0x0045f144 | bytes=2408 | and al, 8 | data
    - 起点 0x0045f145 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#10 @ file 0x0005fb20 / VA 0x0045fb20 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0045fb18 | bytes=94 | xchg esp, eax | data
    - 起点 0x0045fb19 | bytes=a9360083c4 | test eax, 0xc4830036 | data
    - 起点 0x0045fb1a | bytes=360083c408bf68 | add byte ptr ss:[ebx + 0x68bf08c4], al | data
    - 起点 0x0045fb1b | bytes=0083c408bf68 | add byte ptr [ebx + 0x68bf08c4], al | data
    - 起点 0x0045fb1c | bytes=83c408 | add esp, 8 | data
    - 起点 0x0045fb1d | bytes=c408 | les ecx, ptr [eax] | data
    - 起点 0x0045fb1e | bytes=08bf68167e00 | or byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0045fb1f | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#11 @ file 0x00065a35 / VA 0x00465a35 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00465a2d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x00465a2e | bytes=4c | dec esp | data
    - 起点 0x00465a2f | bytes=240c | and al, 0xc | data
    - 起点 0x00465a30 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x00465a31 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00465a32 | bytes=44 | inc esp | data
    - 起点 0x00465a33 | bytes=240c | and al, 0xc | data
    - 起点 0x00465a34 | bytes=0c68 | or al, 0x68 | data
- 命中#12 @ file 0x00065ad5 / VA 0x00465ad5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00465acd | bytes=8d4c2478 | lea ecx, [esp + 0x78] | data
    - 起点 0x00465ace | bytes=4c | dec esp | data
    - 起点 0x00465acf | bytes=2478 | and al, 0x78 | data
    - 起点 0x00465ad0 | bytes=78c7 | js 0x465a99 | data
    - 起点 0x00465ad1 | bytes=c744247868167e00 | mov dword ptr [esp + 0x78], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00465ad2 | bytes=44 | inc esp | data
    - 起点 0x00465ad3 | bytes=2478 | and al, 0x78 | data
    - 起点 0x00465ad4 | bytes=7868 | js 0x465b3e | data
- 命中#13 @ file 0x00073ee4 / VA 0x00473ee4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00473edc | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00473edd | bytes=4c | dec esp | data
    - 起点 0x00473ede | bytes=2410 | and al, 0x10 | data
    - 起点 0x00473edf | bytes=10c7 | adc bh, al | data
    - 起点 0x00473ee0 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00473ee1 | bytes=44 | inc esp | data
    - 起点 0x00473ee2 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00473ee3 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#14 @ file 0x00073fa1 / VA 0x00473fa1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00473f99 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x00473f9a | bytes=4c | dec esp | data
    - 起点 0x00473f9b | bytes=2414 | and al, 0x14 | data
    - 起点 0x00473f9c | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x00473f9d | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00473f9e | bytes=44 | inc esp | data
    - 起点 0x00473f9f | bytes=2414 | and al, 0x14 | data
    - 起点 0x00473fa0 | bytes=1468 | adc al, 0x68 | data
- 命中#15 @ file 0x00079552 / VA 0x00479552 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0047954a | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0047954b | bytes=00e8 | add al, ch | data
    - 起点 0x0047954c | bytes=e8ff18fcff | call 0x43ae50 | data
    - 起点 0x0047954d | bytes=ff18 | call ptr [eax] | data
    - 起点 0x0047954e | bytes=18fc | sbb ah, bh | data
    - 起点 0x0047954f | bytes=fc | cld  | data
    - 起点 0x00479550 | bytes=<decode-fail> |   | data
    - 起点 0x00479551 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#16 @ file 0x0007a9e5 / VA 0x0047a9e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047a9dd | bytes=ce | into  | data
    - 起点 0x0047a9de | bytes=50 | push eax | data
    - 起点 0x0047a9df | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047a9e0 | bytes=46 | inc esi | data
    - 起点 0x0047a9e1 | bytes=54 | push esp | data
    - 起点 0x0047a9e2 | bytes=00c7 | add bh, al | data
    - 起点 0x0047a9e3 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047a9e4 | bytes=06 | push es | data
- 命中#17 @ file 0x0007aa12 / VA 0x0047aa12 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047aa0a | bytes=2408 | and al, 8 | data
    - 起点 0x0047aa0b | bytes=08c6 | or dh, al | data
    - 起点 0x0047aa0c | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047aa0d | bytes=46 | inc esi | data
    - 起点 0x0047aa0e | bytes=54 | push esp | data
    - 起点 0x0047aa0f | bytes=00c7 | add bh, al | data
    - 起点 0x0047aa10 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047aa11 | bytes=06 | push es | data
- 命中#18 @ file 0x0007aa3e / VA 0x0047aa3e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0047aa36 | bytes=fb | sti  | data
    - 起点 0x0047aa37 | bytes=ffc6 | inc esi | data
    - 起点 0x0047aa38 | bytes=c6465400 | mov byte ptr [esi + 0x54], 0 | data
    - 起点 0x0047aa39 | bytes=46 | inc esi | data
    - 起点 0x0047aa3a | bytes=54 | push esp | data
    - 起点 0x0047aa3b | bytes=00c7 | add bh, al | data
    - 起点 0x0047aa3c | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0047aa3d | bytes=06 | push es | data
- 命中#19 @ file 0x0009c06f / VA 0x0049c06f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0049c067 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c068 | bytes=00e8 | add al, ch | data
    - 起点 0x0049c069 | bytes=e8e2edf9ff | call 0x43ae50 | data
    - 起点 0x0049c06a | bytes=e2ed | loop 0x49c059 | data
    - 起点 0x0049c06b | bytes=ed | in eax, dx | data
    - 起点 0x0049c06c | bytes=f9 | stc  | data
    - 起点 0x0049c06d | bytes=<decode-fail> |   | data
    - 起点 0x0049c06e | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#20 @ file 0x0009c53a / VA 0x0049c53a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049c532 | bytes=00c7 | add bh, al | data
    - 起点 0x0049c533 | bytes=c78424cc00000068167e00 | mov dword ptr [esp + 0xcc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049c534 | bytes=8424cc | test byte ptr [esp + ecx*8], ah | data
    - 起点 0x0049c535 | bytes=24cc | and al, 0xcc | data
    - 起点 0x0049c536 | bytes=cc | int3  | data
    - 起点 0x0049c537 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c538 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c539 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#21 @ file 0x0009c588 / VA 0x0049c588 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049c580 | bytes=00c7 | add bh, al | data
    - 起点 0x0049c581 | bytes=c78424cc00000068167e00 | mov dword ptr [esp + 0xcc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049c582 | bytes=8424cc | test byte ptr [esp + ecx*8], ah | data
    - 起点 0x0049c583 | bytes=24cc | and al, 0xcc | data
    - 起点 0x0049c584 | bytes=cc | int3  | data
    - 起点 0x0049c585 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c586 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049c587 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#22 @ file 0x0009ca84 / VA 0x0049ca84 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0049ca7c | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0049ca7d | bytes=00e8 | add al, ch | data
    - 起点 0x0049ca7e | bytes=e8cde3f9ff | call 0x43ae50 | data
    - 起点 0x0049ca7f | bytes=cde3 | int 0xe3 | data
    - 起点 0x0049ca80 | bytes=e3f9 | jecxz 0x49ca7b | data
    - 起点 0x0049ca81 | bytes=f9 | stc  | data
    - 起点 0x0049ca82 | bytes=<decode-fail> |   | data
    - 起点 0x0049ca83 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#23 @ file 0x0009d1d5 / VA 0x0049d1d5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d1cd | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d1ce | bytes=4c | dec esp | data
    - 起点 0x0049d1cf | bytes=240c | and al, 0xc | data
    - 起点 0x0049d1d0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d1d1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d1d2 | bytes=44 | inc esp | data
    - 起点 0x0049d1d3 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d1d4 | bytes=0c68 | or al, 0x68 | data
- 命中#24 @ file 0x0009d379 / VA 0x0049d379 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d371 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0049d372 | bytes=4c | dec esp | data
    - 起点 0x0049d373 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0049d374 | bytes=10c7 | adc bh, al | data
    - 起点 0x0049d375 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d376 | bytes=44 | inc esp | data
    - 起点 0x0049d377 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0049d378 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#25 @ file 0x0009d443 / VA 0x0049d443 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d43b | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d43c | bytes=4c | dec esp | data
    - 起点 0x0049d43d | bytes=240c | and al, 0xc | data
    - 起点 0x0049d43e | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d43f | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d440 | bytes=44 | inc esp | data
    - 起点 0x0049d441 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d442 | bytes=0c68 | or al, 0x68 | data
- 命中#26 @ file 0x0009d666 / VA 0x0049d666 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049d65e | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0049d65f | bytes=4c | dec esp | data
    - 起点 0x0049d660 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d661 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0049d662 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049d663 | bytes=44 | inc esp | data
    - 起点 0x0049d664 | bytes=240c | and al, 0xc | data
    - 起点 0x0049d665 | bytes=0c68 | or al, 0x68 | data
- 命中#27 @ file 0x0009db58 / VA 0x0049db58 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049db50 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0049db51 | bytes=4c | dec esp | data
    - 起点 0x0049db52 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0049db53 | bytes=50 | push eax | data
    - 起点 0x0049db54 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049db55 | bytes=44 | inc esp | data
    - 起点 0x0049db56 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0049db57 | bytes=50 | push eax | data
- 命中#28 @ file 0x0009e396 / VA 0x0049e396 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0049e38e | bytes=8d4c2458 | lea ecx, [esp + 0x58] | data
    - 起点 0x0049e38f | bytes=4c | dec esp | data
    - 起点 0x0049e390 | bytes=2458 | and al, 0x58 | data
    - 起点 0x0049e391 | bytes=58 | pop eax | data
    - 起点 0x0049e392 | bytes=c744245868167e00 | mov dword ptr [esp + 0x58], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0049e393 | bytes=44 | inc esp | data
    - 起点 0x0049e394 | bytes=2458 | and al, 0x58 | data
    - 起点 0x0049e395 | bytes=58 | pop eax | data
- 命中#29 @ file 0x000a3955 / VA 0x004a3955 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004a394d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004a394e | bytes=4c | dec esp | data
    - 起点 0x004a394f | bytes=240c | and al, 0xc | data
    - 起点 0x004a3950 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004a3951 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004a3952 | bytes=44 | inc esp | data
    - 起点 0x004a3953 | bytes=240c | and al, 0xc | data
    - 起点 0x004a3954 | bytes=0c68 | or al, 0x68 | data
- 命中#30 @ file 0x000a39fc / VA 0x004a39fc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004a39f4 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004a39f5 | bytes=4c | dec esp | data
    - 起点 0x004a39f6 | bytes=240c | and al, 0xc | data
    - 起点 0x004a39f7 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004a39f8 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004a39f9 | bytes=44 | inc esp | data
    - 起点 0x004a39fa | bytes=240c | and al, 0xc | data
    - 起点 0x004a39fb | bytes=0c68 | or al, 0x68 | data
- 命中#31 @ file 0x000b6c74 / VA 0x004b6c74 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x004b6c6c | bytes=89b42420010000 | mov dword ptr [esp + 0x120], esi | data
    - 起点 0x004b6c6d | bytes=b424 | mov ah, 0x24 | data
    - 起点 0x004b6c6e | bytes=2420 | and al, 0x20 | data
    - 起点 0x004b6c6f | bytes=2001 | and byte ptr [ecx], al | data
    - 起点 0x004b6c70 | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x004b6c71 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004b6c72 | bytes=00bb68167e00 | add byte ptr [ebx + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x004b6c73 | bytes=bb68167e00 | mov ebx, 0x7e1668 | mov reg,imm
- 命中#32 @ file 0x000b9680 / VA 0x004b9680 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004b9678 | bytes=00c7 | add bh, al | data
    - 起点 0x004b9679 | bytes=c784241403000068167e00 | mov dword ptr [esp + 0x314], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004b967a | bytes=842414 | test byte ptr [esp + edx], ah | data
    - 起点 0x004b967b | bytes=2414 | and al, 0x14 | data
    - 起点 0x004b967c | bytes=1403 | adc al, 3 | data
    - 起点 0x004b967d | bytes=0300 | add eax, dword ptr [eax] | data
    - 起点 0x004b967e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004b967f | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#33 @ file 0x000c493b / VA 0x004c493b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004c4933 | bytes=00c7 | add bh, al | data
    - 起点 0x004c4934 | bytes=c78424a000000068167e00 | mov dword ptr [esp + 0xa0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004c4935 | bytes=8424a0 | test byte ptr [eax], ah | data
    - 起点 0x004c4936 | bytes=24a0 | and al, 0xa0 | data
    - 起点 0x004c4937 | bytes=a000000068 | mov al, byte ptr [0x68000000] | data
    - 起点 0x004c4938 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004c4939 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x004c493a | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#34 @ file 0x000c91a0 / VA 0x004c91a0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004c9198 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x004c9199 | bytes=4c | dec esp | data
    - 起点 0x004c919a | bytes=2404 | and al, 4 | data
    - 起点 0x004c919b | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x004c919c | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004c919d | bytes=44 | inc esp | data
    - 起点 0x004c919e | bytes=2404 | and al, 4 | data
    - 起点 0x004c919f | bytes=0468 | add al, 0x68 | data
- 命中#35 @ file 0x000f1bc7 / VA 0x004f1bc7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1bbf | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x004f1bc0 | bytes=4c | dec esp | data
    - 起点 0x004f1bc1 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1bc2 | bytes=48 | dec eax | data
    - 起点 0x004f1bc3 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1bc4 | bytes=44 | inc esp | data
    - 起点 0x004f1bc5 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1bc6 | bytes=48 | dec eax | data
- 命中#36 @ file 0x000f1c8a / VA 0x004f1c8a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1c82 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x004f1c83 | bytes=4c | dec esp | data
    - 起点 0x004f1c84 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1c85 | bytes=48 | dec eax | data
    - 起点 0x004f1c86 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1c87 | bytes=44 | inc esp | data
    - 起点 0x004f1c88 | bytes=2448 | and al, 0x48 | data
    - 起点 0x004f1c89 | bytes=48 | dec eax | data
- 命中#37 @ file 0x000f1e16 / VA 0x004f1e16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1e0e | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x004f1e0f | bytes=4c | dec esp | data
    - 起点 0x004f1e10 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1e11 | bytes=54 | push esp | data
    - 起点 0x004f1e12 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1e13 | bytes=44 | inc esp | data
    - 起点 0x004f1e14 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1e15 | bytes=54 | push esp | data
- 命中#38 @ file 0x000f1eab / VA 0x004f1eab / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f1ea3 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x004f1ea4 | bytes=4c | dec esp | data
    - 起点 0x004f1ea5 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1ea6 | bytes=54 | push esp | data
    - 起点 0x004f1ea7 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f1ea8 | bytes=44 | inc esp | data
    - 起点 0x004f1ea9 | bytes=2454 | and al, 0x54 | data
    - 起点 0x004f1eaa | bytes=54 | push esp | data
- 命中#39 @ file 0x000f301f / VA 0x004f301f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x004f3017 | bytes=2478 | and al, 0x78 | data
    - 起点 0x004f3018 | bytes=78e8 | js 0x4f3002 | data
    - 起点 0x004f3019 | bytes=e8327ef4ff | call 0x43ae50 | data
    - 起点 0x004f301a | bytes=327ef4 | xor bh, byte ptr [esi - 0xc] | data
    - 起点 0x004f301b | bytes=7ef4 | jle 0x4f3011 | data
    - 起点 0x004f301c | bytes=f4 | hlt  | data
    - 起点 0x004f301d | bytes=<decode-fail> |   | data
    - 起点 0x004f301e | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#40 @ file 0x000f37eb / VA 0x004f37eb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x004f37e3 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x004f37e4 | bytes=4c | dec esp | data
    - 起点 0x004f37e5 | bytes=240c | and al, 0xc | data
    - 起点 0x004f37e6 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x004f37e7 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x004f37e8 | bytes=44 | inc esp | data
    - 起点 0x004f37e9 | bytes=240c | and al, 0xc | data
    - 起点 0x004f37ea | bytes=0c68 | or al, 0x68 | data
- 命中#41 @ file 0x0012cc95 / VA 0x0052cc95 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052cc8d | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x0052cc8e | bytes=4c | dec esp | data
    - 起点 0x0052cc8f | bytes=2418 | and al, 0x18 | data
    - 起点 0x0052cc90 | bytes=18c7 | sbb bh, al | data
    - 起点 0x0052cc91 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cc92 | bytes=44 | inc esp | data
    - 起点 0x0052cc93 | bytes=2418 | and al, 0x18 | data
    - 起点 0x0052cc94 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#42 @ file 0x0012cd56 / VA 0x0052cd56 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052cd4e | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0052cd4f | bytes=4c | dec esp | data
    - 起点 0x0052cd50 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0052cd51 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0052cd52 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cd53 | bytes=44 | inc esp | data
    - 起点 0x0052cd54 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0052cd55 | bytes=1468 | adc al, 0x68 | data
- 命中#43 @ file 0x0012cf07 / VA 0x0052cf07 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0052ceff | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x0052cf00 | bytes=4c | dec esp | data
    - 起点 0x0052cf01 | bytes=242c | and al, 0x2c | data
    - 起点 0x0052cf02 | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x0052cf03 | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0052cf04 | bytes=44 | inc esp | data
    - 起点 0x0052cf05 | bytes=242c | and al, 0x2c | data
    - 起点 0x0052cf06 | bytes=2c68 | sub al, 0x68 | data
- 命中#44 @ file 0x0012cff2 / VA 0x0052cff2 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0052cfea | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0052cfeb | bytes=00e8 | add al, ch | data
    - 起点 0x0052cfec | bytes=e85fdef0ff | call 0x43ae50 | data
    - 起点 0x0052cfed | bytes=5f | pop edi | data
    - 起点 0x0052cfee | bytes=def0 | fdivrp st(0) | data
    - 起点 0x0052cfef | bytes=<decode-fail> |   | data
    - 起点 0x0052cff0 | bytes=<decode-fail> |   | data
    - 起点 0x0052cff1 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#45 @ file 0x0012d00b / VA 0x0052d00b / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0052d003 | bytes=eb0a | jmp 0x52d00f | data
    - 起点 0x0052d004 | bytes=0abdb0167e00 | or bh, byte ptr [ebp + 0x7e16b0] | data
    - 起点 0x0052d005 | bytes=bdb0167e00 | mov ebp, 0x7e16b0 | data
    - 起点 0x0052d006 | bytes=b016 | mov al, 0x16 | data
    - 起点 0x0052d007 | bytes=16 | push ss | data
    - 起点 0x0052d008 | bytes=7e00 | jle 0x52d00a | data
    - 起点 0x0052d009 | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0052d00a | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#46 @ file 0x0013049b / VA 0x0053049b / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00530493 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00530494 | bytes=74e8 | je 0x53047e | data
    - 起点 0x00530495 | bytes=e8b6a9f0ff | call 0x43ae50 | data
    - 起点 0x00530496 | bytes=b6a9 | mov dh, 0xa9 | data
    - 起点 0x00530497 | bytes=a9f0ffbe68 | test eax, 0x68befff0 | data
    - 起点 0x00530498 | bytes=<decode-fail> |   | data
    - 起点 0x00530499 | bytes=<decode-fail> |   | data
    - 起点 0x0053049a | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#47 @ file 0x00130a78 / VA 0x00530a78 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00530a70 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00530a71 | bytes=4c | dec esp | data
    - 起点 0x00530a72 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530a73 | bytes=10c7 | adc bh, al | data
    - 起点 0x00530a74 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00530a75 | bytes=44 | inc esp | data
    - 起点 0x00530a76 | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530a77 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#48 @ file 0x00130b10 / VA 0x00530b10 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00530b08 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x00530b09 | bytes=4c | dec esp | data
    - 起点 0x00530b0a | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530b0b | bytes=10c7 | adc bh, al | data
    - 起点 0x00530b0c | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00530b0d | bytes=44 | inc esp | data
    - 起点 0x00530b0e | bytes=2410 | and al, 0x10 | data
    - 起点 0x00530b0f | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#49 @ file 0x00130ba5 / VA 0x00530ba5 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00530b9d | bytes=2474 | and al, 0x74 | data
    - 起点 0x00530b9e | bytes=74e8 | je 0x530b88 | data
    - 起点 0x00530b9f | bytes=e8aca2f0ff | call 0x43ae50 | data
    - 起点 0x00530ba0 | bytes=ac | lodsb al, byte ptr [esi] | data
    - 起点 0x00530ba1 | bytes=a2f0ffbf68 | mov byte ptr [0x68bffff0], al | data
    - 起点 0x00530ba2 | bytes=<decode-fail> |   | data
    - 起点 0x00530ba3 | bytes=<decode-fail> |   | data
    - 起点 0x00530ba4 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#50 @ file 0x0013165f / VA 0x0053165f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00531657 | bytes=8d4c243c | lea ecx, [esp + 0x3c] | data
    - 起点 0x00531658 | bytes=4c | dec esp | data
    - 起点 0x00531659 | bytes=243c | and al, 0x3c | data
    - 起点 0x0053165a | bytes=3cc7 | cmp al, 0xc7 | data
    - 起点 0x0053165b | bytes=c744243c68167e00 | mov dword ptr [esp + 0x3c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0053165c | bytes=44 | inc esp | data
    - 起点 0x0053165d | bytes=243c | and al, 0x3c | data
    - 起点 0x0053165e | bytes=3c68 | cmp al, 0x68 | data
- 命中#51 @ file 0x001317b9 / VA 0x005317b9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005317b1 | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x005317b2 | bytes=4c | dec esp | data
    - 起点 0x005317b3 | bytes=2404 | and al, 4 | data
    - 起点 0x005317b4 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x005317b5 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005317b6 | bytes=44 | inc esp | data
    - 起点 0x005317b7 | bytes=2404 | and al, 4 | data
    - 起点 0x005317b8 | bytes=0468 | add al, 0x68 | data
- 命中#52 @ file 0x00131835 / VA 0x00531835 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0053182d | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x0053182e | bytes=4c | dec esp | data
    - 起点 0x0053182f | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531830 | bytes=70c7 | jo 0x5317f9 | data
    - 起点 0x00531831 | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00531832 | bytes=44 | inc esp | data
    - 起点 0x00531833 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531834 | bytes=7068 | jo 0x53189e | data
- 命中#53 @ file 0x0013186e / VA 0x0053186e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00531866 | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00531867 | bytes=4c | dec esp | data
    - 起点 0x00531868 | bytes=2470 | and al, 0x70 | data
    - 起点 0x00531869 | bytes=70c7 | jo 0x531832 | data
    - 起点 0x0053186a | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0053186b | bytes=44 | inc esp | data
    - 起点 0x0053186c | bytes=2470 | and al, 0x70 | data
    - 起点 0x0053186d | bytes=7068 | jo 0x5318d7 | data
- 命中#54 @ file 0x00131894 / VA 0x00531894 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0053188c | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0053188d | bytes=4c | dec esp | data
    - 起点 0x0053188e | bytes=2404 | and al, 4 | data
    - 起点 0x0053188f | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x00531890 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00531891 | bytes=44 | inc esp | data
    - 起点 0x00531892 | bytes=2404 | and al, 4 | data
    - 起点 0x00531893 | bytes=0468 | add al, 0x68 | data
- 命中#55 @ file 0x00133edc / VA 0x00533edc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00533ed4 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00533ed5 | bytes=4c | dec esp | data
    - 起点 0x00533ed6 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00533ed7 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00533ed8 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00533ed9 | bytes=44 | inc esp | data
    - 起点 0x00533eda | bytes=2468 | and al, 0x68 | data
    - 起点 0x00533edb | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#56 @ file 0x00133f29 / VA 0x00533f29 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov [reg/mem],imm(c6/c7=0xc7)`, `mov [reg/mem],imm(other-opcode)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00533f21 | bytes=8d4c2464 | lea ecx, [esp + 0x64] | data
    - 起点 0x00533f22 | bytes=4c | dec esp | data
    - 起点 0x00533f23 | bytes=2464 | and al, 0x64 | data
    - 起点 0x00533f24 | bytes=64c744246468167e00 | mov dword ptr fs:[esp + 0x64], 0x7e1668 | mov [reg/mem],imm(other-opcode)
    - 起点 0x00533f25 | bytes=c744246468167e00 | mov dword ptr [esp + 0x64], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00533f26 | bytes=44 | inc esp | data
    - 起点 0x00533f27 | bytes=2464 | and al, 0x64 | data
    - 起点 0x00533f28 | bytes=6468167e00e8 | push 0xe8007e16 | disasm_ambiguity
- 命中#57 @ file 0x0013512c / VA 0x0053512c / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00535124 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00535125 | bytes=00e8 | add al, ch | data
    - 起点 0x00535126 | bytes=e8255df0ff | call 0x43ae50 | data
    - 起点 0x00535127 | bytes=255df0ffbd | and eax, 0xbdfff05d | data
    - 起点 0x00535128 | bytes=5d | pop ebp | data
    - 起点 0x00535129 | bytes=<decode-fail> |   | data
    - 起点 0x0053512a | bytes=<decode-fail> |   | data
    - 起点 0x0053512b | bytes=bd68167e00 | mov ebp, 0x7e1668 | mov reg,imm
- 命中#58 @ file 0x00135a62 / VA 0x00535a62 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00535a5a | bytes=53 | push ebx | data
    - 起点 0x00535a5b | bytes=004956 | add byte ptr [ecx + 0x56], cl | data
    - 起点 0x00535a5c | bytes=49 | dec ecx | data
    - 起点 0x00535a5d | bytes=56 | push esi | data
    - 起点 0x00535a5e | bytes=53 | push ebx | data
    - 起点 0x00535a5f | bytes=00c7 | add bh, al | data
    - 起点 0x00535a60 | bytes=c70168167e00 | mov dword ptr [ecx], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00535a61 | bytes=016816 | add dword ptr [eax + 0x16], ebp | data
- 命中#59 @ file 0x00135a8c / VA 0x00535a8c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00535a84 | bytes=c853f0ff | enter -0xfad, -1 | data
    - 起点 0x00535a85 | bytes=53 | push ebx | data
    - 起点 0x00535a86 | bytes=f0ff8bcec70668 | lock dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00535a87 | bytes=ff8bcec70668 | dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00535a88 | bytes=8bce | mov ecx, esi | data
    - 起点 0x00535a89 | bytes=ce | into  | data
    - 起点 0x00535a8a | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00535a8b | bytes=06 | push es | data
- 命中#60 @ file 0x00137d62 / VA 0x00537d62 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00537d5a | bytes=00c7 | add bh, al | data
    - 起点 0x00537d5b | bytes=c78424b800000068167e00 | mov dword ptr [esp + 0xb8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00537d5c | bytes=8424b8 | test byte ptr [eax + edi*4], ah | data
    - 起点 0x00537d5d | bytes=24b8 | and al, 0xb8 | data
    - 起点 0x00537d5e | bytes=b800000068 | mov eax, 0x68000000 | data
    - 起点 0x00537d5f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00537d60 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00537d61 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#61 @ file 0x00137db7 / VA 0x00537db7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00537daf | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00537db0 | bytes=4c | dec esp | data
    - 起点 0x00537db1 | bytes=244c | and al, 0x4c | data
    - 起点 0x00537db2 | bytes=4c | dec esp | data
    - 起点 0x00537db3 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00537db4 | bytes=44 | inc esp | data
    - 起点 0x00537db5 | bytes=244c | and al, 0x4c | data
    - 起点 0x00537db6 | bytes=4c | dec esp | data
- 命中#62 @ file 0x00138cab / VA 0x00538cab / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00538ca3 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00538ca4 | bytes=4c | dec esp | data
    - 起点 0x00538ca5 | bytes=2400 | and al, 0 | data
    - 起点 0x00538ca6 | bytes=00c7 | add bh, al | data
    - 起点 0x00538ca7 | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00538ca8 | bytes=44 | inc esp | data
    - 起点 0x00538ca9 | bytes=2400 | and al, 0 | data
    - 起点 0x00538caa | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#63 @ file 0x00138d24 / VA 0x00538d24 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00538d1c | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00538d1d | bytes=4c | dec esp | data
    - 起点 0x00538d1e | bytes=2400 | and al, 0 | data
    - 起点 0x00538d1f | bytes=00c7 | add bh, al | data
    - 起点 0x00538d20 | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00538d21 | bytes=44 | inc esp | data
    - 起点 0x00538d22 | bytes=2400 | and al, 0 | data
    - 起点 0x00538d23 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#64 @ file 0x00138f48 / VA 0x00538f48 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00538f40 | bytes=1200 | adc al, byte ptr [eax] | data
    - 起点 0x00538f41 | bytes=00c6 | add dh, al | data
    - 起点 0x00538f42 | bytes=c644241300 | mov byte ptr [esp + 0x13], 0 | data
    - 起点 0x00538f43 | bytes=44 | inc esp | data
    - 起点 0x00538f44 | bytes=2413 | and al, 0x13 | data
    - 起点 0x00538f45 | bytes=1300 | adc eax, dword ptr [eax] | data
    - 起点 0x00538f46 | bytes=00bb68167e00 | add byte ptr [ebx + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x00538f47 | bytes=bb68167e00 | mov ebx, 0x7e1668 | mov reg,imm
- 命中#65 @ file 0x001466f7 / VA 0x005466f7 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005466ef | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005466f0 | bytes=00e8 | add al, ch | data
    - 起点 0x005466f1 | bytes=e85a47efff | call 0x43ae50 | data
    - 起点 0x005466f2 | bytes=5a | pop edx | data
    - 起点 0x005466f3 | bytes=47 | inc edi | data
    - 起点 0x005466f4 | bytes=ef | out dx, eax | data
    - 起点 0x005466f5 | bytes=<decode-fail> |   | data
    - 起点 0x005466f6 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#66 @ file 0x00146736 / VA 0x00546736 / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0054672e | bytes=7405 | je 0x546735 | data
    - 起点 0x0054672f | bytes=05e9950200 | add eax, 0x295e9 | data
    - 起点 0x00546730 | bytes=e995020000 | jmp 0x5469ca | data
    - 起点 0x00546731 | bytes=95 | xchg ebp, eax | data
    - 起点 0x00546732 | bytes=0200 | add al, byte ptr [eax] | data
    - 起点 0x00546733 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00546734 | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x00546735 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#67 @ file 0x00146cdf / VA 0x00546cdf / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x00546cd7 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00546cd8 | bytes=00e8 | add al, ch | data
    - 起点 0x00546cd9 | bytes=e87241efff | call 0x43ae50 | data
    - 起点 0x00546cda | bytes=7241 | jb 0x546d1d | data
    - 起点 0x00546cdb | bytes=41 | inc ecx | data
    - 起点 0x00546cdc | bytes=ef | out dx, eax | data
    - 起点 0x00546cdd | bytes=<decode-fail> |   | data
    - 起点 0x00546cde | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#68 @ file 0x001470f5 / VA 0x005470f5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005470ed | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005470ee | bytes=4c | dec esp | data
    - 起点 0x005470ef | bytes=240c | and al, 0xc | data
    - 起点 0x005470f0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005470f1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005470f2 | bytes=44 | inc esp | data
    - 起点 0x005470f3 | bytes=240c | and al, 0xc | data
    - 起点 0x005470f4 | bytes=0c68 | or al, 0x68 | data
- 命中#69 @ file 0x00159312 / VA 0x00559312 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0055930a | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x0055930b | bytes=4c | dec esp | data
    - 起点 0x0055930c | bytes=2438 | and al, 0x38 | data
    - 起点 0x0055930d | bytes=38c7 | cmp bh, al | data
    - 起点 0x0055930e | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0055930f | bytes=44 | inc esp | data
    - 起点 0x00559310 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00559311 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#70 @ file 0x00159656 / VA 0x00559656 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0055964e | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0055964f | bytes=4c | dec esp | data
    - 起点 0x00559650 | bytes=2408 | and al, 8 | data
    - 起点 0x00559651 | bytes=08c7 | or bh, al | data
    - 起点 0x00559652 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00559653 | bytes=44 | inc esp | data
    - 起点 0x00559654 | bytes=2408 | and al, 8 | data
    - 起点 0x00559655 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#71 @ file 0x0015ce5e / VA 0x0055ce5e / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x0055ce56 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0055ce57 | bytes=00bdb0167e00 | add byte ptr [ebp + 0x7e16b0], bh | data
    - 起点 0x0055ce58 | bytes=bdb0167e00 | mov ebp, 0x7e16b0 | data
    - 起点 0x0055ce59 | bytes=b016 | mov al, 0x16 | data
    - 起点 0x0055ce5a | bytes=16 | push ss | data
    - 起点 0x0055ce5b | bytes=7e00 | jle 0x55ce5d | data
    - 起点 0x0055ce5c | bytes=00bf68167e00 | add byte ptr [edi + 0x7e1668], bh | disasm_ambiguity
    - 起点 0x0055ce5d | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#72 @ file 0x001962db / VA 0x005962db / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005962d3 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005962d4 | bytes=4c | dec esp | data
    - 起点 0x005962d5 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005962d6 | bytes=44 | inc esp | data
    - 起点 0x005962d7 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005962d8 | bytes=44 | inc esp | data
    - 起点 0x005962d9 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005962da | bytes=44 | inc esp | data
- 命中#73 @ file 0x001979df / VA 0x005979df / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005979d7 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x005979d8 | bytes=4c | dec esp | data
    - 起点 0x005979d9 | bytes=2450 | and al, 0x50 | data
    - 起点 0x005979da | bytes=50 | push eax | data
    - 起点 0x005979db | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005979dc | bytes=44 | inc esp | data
    - 起点 0x005979dd | bytes=2450 | and al, 0x50 | data
    - 起点 0x005979de | bytes=50 | push eax | data
- 命中#74 @ file 0x00197cdd / VA 0x00597cdd / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597cd5 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597cd6 | bytes=4c | dec esp | data
    - 起点 0x00597cd7 | bytes=244c | and al, 0x4c | data
    - 起点 0x00597cd8 | bytes=4c | dec esp | data
    - 起点 0x00597cd9 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597cda | bytes=44 | inc esp | data
    - 起点 0x00597cdb | bytes=244c | and al, 0x4c | data
    - 起点 0x00597cdc | bytes=4c | dec esp | data
- 命中#75 @ file 0x00197d20 / VA 0x00597d20 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597d18 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597d19 | bytes=4c | dec esp | data
    - 起点 0x00597d1a | bytes=244c | and al, 0x4c | data
    - 起点 0x00597d1b | bytes=4c | dec esp | data
    - 起点 0x00597d1c | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597d1d | bytes=44 | inc esp | data
    - 起点 0x00597d1e | bytes=244c | and al, 0x4c | data
    - 起点 0x00597d1f | bytes=4c | dec esp | data
- 命中#76 @ file 0x00197f1c / VA 0x00597f1c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597f14 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x00597f15 | bytes=4c | dec esp | data
    - 起点 0x00597f16 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00597f17 | bytes=50 | push eax | data
    - 起点 0x00597f18 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597f19 | bytes=44 | inc esp | data
    - 起点 0x00597f1a | bytes=2450 | and al, 0x50 | data
    - 起点 0x00597f1b | bytes=50 | push eax | data
- 命中#77 @ file 0x00197f60 / VA 0x00597f60 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00597f58 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00597f59 | bytes=4c | dec esp | data
    - 起点 0x00597f5a | bytes=244c | and al, 0x4c | data
    - 起点 0x00597f5b | bytes=4c | dec esp | data
    - 起点 0x00597f5c | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00597f5d | bytes=44 | inc esp | data
    - 起点 0x00597f5e | bytes=244c | and al, 0x4c | data
    - 起点 0x00597f5f | bytes=4c | dec esp | data
- 命中#78 @ file 0x001b3e74 / VA 0x005b3e74 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b3e6c | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x005b3e6d | bytes=4c | dec esp | data
    - 起点 0x005b3e6e | bytes=2438 | and al, 0x38 | data
    - 起点 0x005b3e6f | bytes=38c7 | cmp bh, al | data
    - 起点 0x005b3e70 | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b3e71 | bytes=44 | inc esp | data
    - 起点 0x005b3e72 | bytes=2438 | and al, 0x38 | data
    - 起点 0x005b3e73 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#79 @ file 0x001b4185 / VA 0x005b4185 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b417d | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x005b417e | bytes=4c | dec esp | data
    - 起点 0x005b417f | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4180 | bytes=20c7 | and bh, al | data
    - 起点 0x005b4181 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b4182 | bytes=44 | inc esp | data
    - 起点 0x005b4183 | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4184 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#80 @ file 0x001b424d / VA 0x005b424d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b4245 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x005b4246 | bytes=4c | dec esp | data
    - 起点 0x005b4247 | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b4248 | bytes=20c7 | and bh, al | data
    - 起点 0x005b4249 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b424a | bytes=44 | inc esp | data
    - 起点 0x005b424b | bytes=2420 | and al, 0x20 | data
    - 起点 0x005b424c | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#81 @ file 0x001b8bb9 / VA 0x005b8bb9 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b8bb1 | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x005b8bb2 | bytes=4c | dec esp | data
    - 起点 0x005b8bb3 | bytes=2418 | and al, 0x18 | data
    - 起点 0x005b8bb4 | bytes=18c7 | sbb bh, al | data
    - 起点 0x005b8bb5 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b8bb6 | bytes=44 | inc esp | data
    - 起点 0x005b8bb7 | bytes=2418 | and al, 0x18 | data
    - 起点 0x005b8bb8 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#82 @ file 0x001b9eb7 / VA 0x005b9eb7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005b9eaf | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005b9eb0 | bytes=4c | dec esp | data
    - 起点 0x005b9eb1 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005b9eb2 | bytes=10c7 | adc bh, al | data
    - 起点 0x005b9eb3 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005b9eb4 | bytes=44 | inc esp | data
    - 起点 0x005b9eb5 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005b9eb6 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#83 @ file 0x001ba952 / VA 0x005ba952 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ba94a | bytes=00c7 | add bh, al | data
    - 起点 0x005ba94b | bytes=c784240401000068167e00 | mov dword ptr [esp + 0x104], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ba94c | bytes=842404 | test byte ptr [esp + eax], ah | data
    - 起点 0x005ba94d | bytes=2404 | and al, 4 | data
    - 起点 0x005ba94e | bytes=0401 | add al, 1 | data
    - 起点 0x005ba94f | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x005ba950 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005ba951 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#84 @ file 0x001bfb4b / VA 0x005bfb4b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005bfb43 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005bfb44 | bytes=4c | dec esp | data
    - 起点 0x005bfb45 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005bfb46 | bytes=44 | inc esp | data
    - 起点 0x005bfb47 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005bfb48 | bytes=44 | inc esp | data
    - 起点 0x005bfb49 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005bfb4a | bytes=44 | inc esp | data
- 命中#85 @ file 0x001c0707 / VA 0x005c0707 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c06ff | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005c0700 | bytes=4c | dec esp | data
    - 起点 0x005c0701 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0702 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005c0703 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c0704 | bytes=44 | inc esp | data
    - 起点 0x005c0705 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0706 | bytes=1468 | adc al, 0x68 | data
- 命中#86 @ file 0x001c0773 / VA 0x005c0773 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c076b | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005c076c | bytes=4c | dec esp | data
    - 起点 0x005c076d | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c076e | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005c076f | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c0770 | bytes=44 | inc esp | data
    - 起点 0x005c0771 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005c0772 | bytes=1468 | adc al, 0x68 | data
- 命中#87 @ file 0x001c13b8 / VA 0x005c13b8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c13b0 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x005c13b1 | bytes=4c | dec esp | data
    - 起点 0x005c13b2 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005c13b3 | bytes=44 | inc esp | data
    - 起点 0x005c13b4 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c13b5 | bytes=44 | inc esp | data
    - 起点 0x005c13b6 | bytes=2444 | and al, 0x44 | data
    - 起点 0x005c13b7 | bytes=44 | inc esp | data
- 命中#88 @ file 0x001c1451 / VA 0x005c1451 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005c1449 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005c144a | bytes=4c | dec esp | data
    - 起点 0x005c144b | bytes=244c | and al, 0x4c | data
    - 起点 0x005c144c | bytes=4c | dec esp | data
    - 起点 0x005c144d | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005c144e | bytes=44 | inc esp | data
    - 起点 0x005c144f | bytes=244c | and al, 0x4c | data
    - 起点 0x005c1450 | bytes=4c | dec esp | data
- 命中#89 @ file 0x001cb5e8 / VA 0x005cb5e8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cb5e0 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005cb5e1 | bytes=4c | dec esp | data
    - 起点 0x005cb5e2 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb5e3 | bytes=08c7 | or bh, al | data
    - 起点 0x005cb5e4 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cb5e5 | bytes=44 | inc esp | data
    - 起点 0x005cb5e6 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb5e7 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#90 @ file 0x001cb6a4 / VA 0x005cb6a4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cb69c | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005cb69d | bytes=4c | dec esp | data
    - 起点 0x005cb69e | bytes=2408 | and al, 8 | data
    - 起点 0x005cb69f | bytes=08c7 | or bh, al | data
    - 起点 0x005cb6a0 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cb6a1 | bytes=44 | inc esp | data
    - 起点 0x005cb6a2 | bytes=2408 | and al, 8 | data
    - 起点 0x005cb6a3 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#91 @ file 0x001ccc00 / VA 0x005ccc00 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ccbf8 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005ccbf9 | bytes=4c | dec esp | data
    - 起点 0x005ccbfa | bytes=2410 | and al, 0x10 | data
    - 起点 0x005ccbfb | bytes=10c7 | adc bh, al | data
    - 起点 0x005ccbfc | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ccbfd | bytes=44 | inc esp | data
    - 起点 0x005ccbfe | bytes=2410 | and al, 0x10 | data
    - 起点 0x005ccbff | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#92 @ file 0x001cce15 / VA 0x005cce15 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cce0d | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005cce0e | bytes=4c | dec esp | data
    - 起点 0x005cce0f | bytes=2410 | and al, 0x10 | data
    - 起点 0x005cce10 | bytes=10c7 | adc bh, al | data
    - 起点 0x005cce11 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cce12 | bytes=44 | inc esp | data
    - 起点 0x005cce13 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005cce14 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#93 @ file 0x001ce613 / VA 0x005ce613 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ce60b | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x005ce60c | bytes=4c | dec esp | data
    - 起点 0x005ce60d | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce60e | bytes=28c7 | sub bh, al | data
    - 起点 0x005ce60f | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ce610 | bytes=44 | inc esp | data
    - 起点 0x005ce611 | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce612 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#94 @ file 0x001ce784 / VA 0x005ce784 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005ce77c | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x005ce77d | bytes=4c | dec esp | data
    - 起点 0x005ce77e | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce77f | bytes=28c7 | sub bh, al | data
    - 起点 0x005ce780 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005ce781 | bytes=44 | inc esp | data
    - 起点 0x005ce782 | bytes=2428 | and al, 0x28 | data
    - 起点 0x005ce783 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#95 @ file 0x001cf0c3 / VA 0x005cf0c3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf0bb | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf0bc | bytes=4c | dec esp | data
    - 起点 0x005cf0bd | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf0be | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf0bf | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf0c0 | bytes=44 | inc esp | data
    - 起点 0x005cf0c1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf0c2 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#96 @ file 0x001cf3c5 / VA 0x005cf3c5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf3bd | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf3be | bytes=4c | dec esp | data
    - 起点 0x005cf3bf | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf3c0 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf3c1 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf3c2 | bytes=44 | inc esp | data
    - 起点 0x005cf3c3 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf3c4 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#97 @ file 0x001cf5d4 / VA 0x005cf5d4 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005cf5cc | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x005cf5cd | bytes=4c | dec esp | data
    - 起点 0x005cf5ce | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf5cf | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x005cf5d0 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005cf5d1 | bytes=44 | inc esp | data
    - 起点 0x005cf5d2 | bytes=2468 | and al, 0x68 | data
    - 起点 0x005cf5d3 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#98 @ file 0x001d305e / VA 0x005d305e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d3056 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d3057 | bytes=4c | dec esp | data
    - 起点 0x005d3058 | bytes=240c | and al, 0xc | data
    - 起点 0x005d3059 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d305a | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d305b | bytes=44 | inc esp | data
    - 起点 0x005d305c | bytes=240c | and al, 0xc | data
    - 起点 0x005d305d | bytes=0c68 | or al, 0x68 | data
- 命中#99 @ file 0x001d30a5 / VA 0x005d30a5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d309d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d309e | bytes=4c | dec esp | data
    - 起点 0x005d309f | bytes=240c | and al, 0xc | data
    - 起点 0x005d30a0 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d30a1 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d30a2 | bytes=44 | inc esp | data
    - 起点 0x005d30a3 | bytes=240c | and al, 0xc | data
    - 起点 0x005d30a4 | bytes=0c68 | or al, 0x68 | data
- 命中#100 @ file 0x001d5c74 / VA 0x005d5c74 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d5c6c | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005d5c6d | bytes=4c | dec esp | data
    - 起点 0x005d5c6e | bytes=2410 | and al, 0x10 | data
    - 起点 0x005d5c6f | bytes=10c7 | adc bh, al | data
    - 起点 0x005d5c70 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d5c71 | bytes=44 | inc esp | data
    - 起点 0x005d5c72 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005d5c73 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#101 @ file 0x001d687c / VA 0x005d687c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d6874 | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x005d6875 | bytes=4c | dec esp | data
    - 起点 0x005d6876 | bytes=240c | and al, 0xc | data
    - 起点 0x005d6877 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x005d6878 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d6879 | bytes=44 | inc esp | data
    - 起点 0x005d687a | bytes=240c | and al, 0xc | data
    - 起点 0x005d687b | bytes=0c68 | or al, 0x68 | data
- 命中#102 @ file 0x001d7cb7 / VA 0x005d7cb7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005d7caf | bytes=00c7 | add bh, al | data
    - 起点 0x005d7cb0 | bytes=c78424b000000068167e00 | mov dword ptr [esp + 0xb0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005d7cb1 | bytes=8424b0 | test byte ptr [eax + esi*4], ah | data
    - 起点 0x005d7cb2 | bytes=24b0 | and al, 0xb0 | data
    - 起点 0x005d7cb3 | bytes=b000 | mov al, 0 | data
    - 起点 0x005d7cb4 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005d7cb5 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005d7cb6 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#103 @ file 0x001e53c5 / VA 0x005e53c5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e53bd | bytes=00c7 | add bh, al | data
    - 起点 0x005e53be | bytes=c78424fc00000068167e00 | mov dword ptr [esp + 0xfc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e53bf | bytes=8424fc | test byte ptr [esp + edi*8], ah | data
    - 起点 0x005e53c0 | bytes=24fc | and al, 0xfc | data
    - 起点 0x005e53c1 | bytes=fc | cld  | data
    - 起点 0x005e53c2 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005e53c3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005e53c4 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#104 @ file 0x001e6616 / VA 0x005e6616 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e660e | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005e660f | bytes=4c | dec esp | data
    - 起点 0x005e6610 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e6611 | bytes=4c | dec esp | data
    - 起点 0x005e6612 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e6613 | bytes=44 | inc esp | data
    - 起点 0x005e6614 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e6615 | bytes=4c | dec esp | data
- 命中#105 @ file 0x001e66b8 / VA 0x005e66b8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e66b0 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x005e66b1 | bytes=4c | dec esp | data
    - 起点 0x005e66b2 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e66b3 | bytes=4c | dec esp | data
    - 起点 0x005e66b4 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e66b5 | bytes=44 | inc esp | data
    - 起点 0x005e66b6 | bytes=244c | and al, 0x4c | data
    - 起点 0x005e66b7 | bytes=4c | dec esp | data
- 命中#106 @ file 0x001e7883 / VA 0x005e7883 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e787b | bytes=8d4c2440 | lea ecx, [esp + 0x40] | data
    - 起点 0x005e787c | bytes=4c | dec esp | data
    - 起点 0x005e787d | bytes=2440 | and al, 0x40 | data
    - 起点 0x005e787e | bytes=40 | inc eax | data
    - 起点 0x005e787f | bytes=c744244068167e00 | mov dword ptr [esp + 0x40], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e7880 | bytes=44 | inc esp | data
    - 起点 0x005e7881 | bytes=2440 | and al, 0x40 | data
    - 起点 0x005e7882 | bytes=40 | inc eax | data
- 命中#107 @ file 0x001e7c6f / VA 0x005e7c6f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005e7c67 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005e7c68 | bytes=4c | dec esp | data
    - 起点 0x005e7c69 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005e7c6a | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005e7c6b | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005e7c6c | bytes=44 | inc esp | data
    - 起点 0x005e7c6d | bytes=2414 | and al, 0x14 | data
    - 起点 0x005e7c6e | bytes=1468 | adc al, 0x68 | data
- 命中#108 @ file 0x001e7e58 / VA 0x005e7e58 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005e7e50 | bytes=247c | and al, 0x7c | data
    - 起点 0x005e7e51 | bytes=7ce8 | jl 0x5e7e3b | data
    - 起点 0x005e7e52 | bytes=e8f92fe5ff | call 0x43ae50 | data
    - 起点 0x005e7e53 | bytes=f9 | stc  | data
    - 起点 0x005e7e54 | bytes=2f | das  | data
    - 起点 0x005e7e55 | bytes=e5ff | in eax, 0xff | data
    - 起点 0x005e7e56 | bytes=<decode-fail> |   | data
    - 起点 0x005e7e57 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#109 @ file 0x001f7b3d / VA 0x005f7b3d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f7b35 | bytes=17 | pop ss | data
    - 起点 0x005f7b36 | bytes=33e4 | xor esp, esp | data
    - 起点 0x005f7b37 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7b38 | bytes=ffc7 | inc edi | data
    - 起点 0x005f7b39 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f7b3a | bytes=44 | inc esp | data
    - 起点 0x005f7b3b | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7b3c | bytes=1468 | adc al, 0x68 | data
- 命中#110 @ file 0x001f7cc1 / VA 0x005f7cc1 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7cb9 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7cba | bytes=00e8 | add al, ch | data
    - 起点 0x005f7cbb | bytes=e89031e4ff | call 0x43ae50 | data
    - 起点 0x005f7cbc | bytes=90 | nop  | data
    - 起点 0x005f7cbd | bytes=31e4 | xor esp, esp | data
    - 起点 0x005f7cbe | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7cbf | bytes=<decode-fail> |   | data
    - 起点 0x005f7cc0 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#111 @ file 0x001f7d69 / VA 0x005f7d69 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7d61 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7d62 | bytes=00e8 | add al, ch | data
    - 起点 0x005f7d63 | bytes=e8e830e4ff | call 0x43ae50 | data
    - 起点 0x005f7d64 | bytes=e830e4ffbe | call 0xbf5f6199 | data
    - 起点 0x005f7d65 | bytes=30e4 | xor ah, ah | data
    - 起点 0x005f7d66 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7d67 | bytes=<decode-fail> |   | data
    - 起点 0x005f7d68 | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#112 @ file 0x001f7e61 / VA 0x005f7e61 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f7e59 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f7e5a | bytes=4c | dec esp | data
    - 起点 0x005f7e5b | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7e5c | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f7e5d | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f7e5e | bytes=44 | inc esp | data
    - 起点 0x005f7e5f | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f7e60 | bytes=1468 | adc al, 0x68 | data
- 命中#113 @ file 0x001f7f9f / VA 0x005f7f9f / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f7f97 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f7f98 | bytes=00e8 | add al, ch | data
    - 起点 0x005f7f99 | bytes=e8b22ee4ff | call 0x43ae50 | data
    - 起点 0x005f7f9a | bytes=b22e | mov dl, 0x2e | data
    - 起点 0x005f7f9b | bytes=2ee4ff | in al, 0xff | data
    - 起点 0x005f7f9c | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f7f9d | bytes=<decode-fail> |   | data
    - 起点 0x005f7f9e | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#114 @ file 0x001f803b / VA 0x005f803b / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f8033 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8034 | bytes=00e8 | add al, ch | data
    - 起点 0x005f8035 | bytes=e8162ee4ff | call 0x43ae50 | data
    - 起点 0x005f8036 | bytes=16 | push ss | data
    - 起点 0x005f8037 | bytes=2ee4ff | in al, 0xff | data
    - 起点 0x005f8038 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f8039 | bytes=<decode-fail> |   | data
    - 起点 0x005f803a | bytes=be68167e00 | mov esi, 0x7e1668 | mov reg,imm
- 命中#115 @ file 0x001f8267 / VA 0x005f8267 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f825f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8260 | bytes=4c | dec esp | data
    - 起点 0x005f8261 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8262 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8263 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8264 | bytes=44 | inc esp | data
    - 起点 0x005f8265 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8266 | bytes=1468 | adc al, 0x68 | data
- 命中#116 @ file 0x001f8451 / VA 0x005f8451 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8449 | bytes=00c7 | add bh, al | data
    - 起点 0x005f844a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f844b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f844c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f844d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f844e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f844f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8450 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#117 @ file 0x001f8477 / VA 0x005f8477 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f846f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8470 | bytes=4c | dec esp | data
    - 起点 0x005f8471 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8472 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8473 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8474 | bytes=44 | inc esp | data
    - 起点 0x005f8475 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8476 | bytes=1468 | adc al, 0x68 | data
- 命中#118 @ file 0x001f8611 / VA 0x005f8611 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8609 | bytes=00c7 | add bh, al | data
    - 起点 0x005f860a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f860b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f860c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f860d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f860e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f860f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8610 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#119 @ file 0x001f8633 / VA 0x005f8633 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f862b | bytes=2128 | and dword ptr [eax], ebp | data
    - 起点 0x005f862c | bytes=28e4 | sub ah, ah | data
    - 起点 0x005f862d | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f862e | bytes=ffc7 | inc edi | data
    - 起点 0x005f862f | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8630 | bytes=44 | inc esp | data
    - 起点 0x005f8631 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8632 | bytes=1468 | adc al, 0x68 | data
- 命中#120 @ file 0x001f8815 / VA 0x005f8815 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f880d | bytes=00c7 | add bh, al | data
    - 起点 0x005f880e | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f880f | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f8810 | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f8811 | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f8812 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8813 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8814 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#121 @ file 0x001f8837 / VA 0x005f8837 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f882f | bytes=1d26e4ffc7 | sbb eax, 0xc7ffe426 | data
    - 起点 0x005f8830 | bytes=26e4ff | in al, 0xff | data
    - 起点 0x005f8831 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f8832 | bytes=ffc7 | inc edi | data
    - 起点 0x005f8833 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8834 | bytes=44 | inc esp | data
    - 起点 0x005f8835 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8836 | bytes=1468 | adc al, 0x68 | data
- 命中#122 @ file 0x001f8a31 / VA 0x005f8a31 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8a29 | bytes=00c7 | add bh, al | data
    - 起点 0x005f8a2a | bytes=c784248000000068167e00 | mov dword ptr [esp + 0x80], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8a2b | bytes=842480 | test byte ptr [eax + eax*4], ah | data
    - 起点 0x005f8a2c | bytes=2480 | and al, 0x80 | data
    - 起点 0x005f8a2d | bytes=800000 | add byte ptr [eax], 0 | data
    - 起点 0x005f8a2e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8a2f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8a30 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#123 @ file 0x001f8a57 / VA 0x005f8a57 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8a4f | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x005f8a50 | bytes=4c | dec esp | data
    - 起点 0x005f8a51 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8a52 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x005f8a53 | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8a54 | bytes=44 | inc esp | data
    - 起点 0x005f8a55 | bytes=2414 | and al, 0x14 | data
    - 起点 0x005f8a56 | bytes=1468 | adc al, 0x68 | data
- 命中#124 @ file 0x001f8cc7 / VA 0x005f8cc7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8cbf | bytes=00c7 | add bh, al | data
    - 起点 0x005f8cc0 | bytes=c78424f001000068167e00 | mov dword ptr [esp + 0x1f0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8cc1 | bytes=8424f0 | test byte ptr [eax + esi*8], ah | data
    - 起点 0x005f8cc2 | bytes=24f0 | and al, 0xf0 | data
    - 起点 0x005f8cc3 | bytes=f00100 | lock add dword ptr [eax], eax | data
    - 起点 0x005f8cc4 | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x005f8cc5 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f8cc6 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#125 @ file 0x001f8e89 / VA 0x005f8e89 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8e81 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005f8e82 | bytes=4c | dec esp | data
    - 起点 0x005f8e83 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8e84 | bytes=10c7 | adc bh, al | data
    - 起点 0x005f8e85 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8e86 | bytes=44 | inc esp | data
    - 起点 0x005f8e87 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8e88 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#126 @ file 0x001f8ff3 / VA 0x005f8ff3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005f8feb | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x005f8fec | bytes=4c | dec esp | data
    - 起点 0x005f8fed | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8fee | bytes=10c7 | adc bh, al | data
    - 起点 0x005f8fef | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005f8ff0 | bytes=44 | inc esp | data
    - 起点 0x005f8ff1 | bytes=2410 | and al, 0x10 | data
    - 起点 0x005f8ff2 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#127 @ file 0x001f9019 / VA 0x005f9019 / .text: 分类集合={ `data`, `mov reg,imm` }, 主分类=`反汇编歧义`
    - 起点 0x005f9011 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x005f9012 | bytes=00e8 | add al, ch | data
    - 起点 0x005f9013 | bytes=e8381ee4ff | call 0x43ae50 | data
    - 起点 0x005f9014 | bytes=381e | cmp byte ptr [esi], bl | data
    - 起点 0x005f9015 | bytes=1e | push ds | data
    - 起点 0x005f9016 | bytes=e4ff | in al, 0xff | data
    - 起点 0x005f9017 | bytes=<decode-fail> |   | data
    - 起点 0x005f9018 | bytes=bf68167e00 | mov edi, 0x7e1668 | mov reg,imm
- 命中#128 @ file 0x001fb034 / VA 0x005fb034 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005fb02c | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x005fb02d | bytes=4c | dec esp | data
    - 起点 0x005fb02e | bytes=2404 | and al, 4 | data
    - 起点 0x005fb02f | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x005fb030 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005fb031 | bytes=44 | inc esp | data
    - 起点 0x005fb032 | bytes=2404 | and al, 4 | data
    - 起点 0x005fb033 | bytes=0468 | add al, 0x68 | data
- 命中#129 @ file 0x001fba6b / VA 0x005fba6b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005fba63 | bytes=8d4c241c | lea ecx, [esp + 0x1c] | data
    - 起点 0x005fba64 | bytes=4c | dec esp | data
    - 起点 0x005fba65 | bytes=241c | and al, 0x1c | data
    - 起点 0x005fba66 | bytes=1cc7 | sbb al, 0xc7 | data
    - 起点 0x005fba67 | bytes=c744241c68167e00 | mov dword ptr [esp + 0x1c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005fba68 | bytes=44 | inc esp | data
    - 起点 0x005fba69 | bytes=241c | and al, 0x1c | data
    - 起点 0x005fba6a | bytes=1c68 | sbb al, 0x68 | data
- 命中#130 @ file 0x001feee1 / VA 0x005feee1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x005feed9 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x005feeda | bytes=4c | dec esp | data
    - 起点 0x005feedb | bytes=2408 | and al, 8 | data
    - 起点 0x005feedc | bytes=08c7 | or bh, al | data
    - 起点 0x005feedd | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x005feede | bytes=44 | inc esp | data
    - 起点 0x005feedf | bytes=2408 | and al, 8 | data
    - 起点 0x005feee0 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#131 @ file 0x00241e97 / VA 0x00641e97 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00641e8f | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x00641e90 | bytes=4c | dec esp | data
    - 起点 0x00641e91 | bytes=240c | and al, 0xc | data
    - 起点 0x00641e92 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x00641e93 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00641e94 | bytes=44 | inc esp | data
    - 起点 0x00641e95 | bytes=240c | and al, 0xc | data
    - 起点 0x00641e96 | bytes=0c68 | or al, 0x68 | data
- 命中#132 @ file 0x00241ecc / VA 0x00641ecc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00641ec4 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00641ec5 | bytes=4c | dec esp | data
    - 起点 0x00641ec6 | bytes=2408 | and al, 8 | data
    - 起点 0x00641ec7 | bytes=08c7 | or bh, al | data
    - 起点 0x00641ec8 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00641ec9 | bytes=44 | inc esp | data
    - 起点 0x00641eca | bytes=2408 | and al, 8 | data
    - 起点 0x00641ecb | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#133 @ file 0x00242028 / VA 0x00642028 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00642020 | bytes=8d4c2434 | lea ecx, [esp + 0x34] | data
    - 起点 0x00642021 | bytes=4c | dec esp | data
    - 起点 0x00642022 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642023 | bytes=34c7 | xor al, 0xc7 | data
    - 起点 0x00642024 | bytes=c744243468167e00 | mov dword ptr [esp + 0x34], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00642025 | bytes=44 | inc esp | data
    - 起点 0x00642026 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642027 | bytes=3468 | xor al, 0x68 | data
- 命中#134 @ file 0x00242108 / VA 0x00642108 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00642100 | bytes=8d4c2434 | lea ecx, [esp + 0x34] | data
    - 起点 0x00642101 | bytes=4c | dec esp | data
    - 起点 0x00642102 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642103 | bytes=34c7 | xor al, 0xc7 | data
    - 起点 0x00642104 | bytes=c744243468167e00 | mov dword ptr [esp + 0x34], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00642105 | bytes=44 | inc esp | data
    - 起点 0x00642106 | bytes=2434 | and al, 0x34 | data
    - 起点 0x00642107 | bytes=3468 | xor al, 0x68 | data
- 命中#135 @ file 0x0025f6f2 / VA 0x0065f6f2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0065f6ea | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x0065f6eb | bytes=4c | dec esp | data
    - 起点 0x0065f6ec | bytes=2468 | and al, 0x68 | data
    - 起点 0x0065f6ed | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x0065f6ee | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0065f6ef | bytes=44 | inc esp | data
    - 起点 0x0065f6f0 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0065f6f1 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#136 @ file 0x00268bd2 / VA 0x00668bd2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00668bca | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00668bcb | bytes=4c | dec esp | data
    - 起点 0x00668bcc | bytes=2474 | and al, 0x74 | data
    - 起点 0x00668bcd | bytes=74c7 | je 0x668b96 | data
    - 起点 0x00668bce | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00668bcf | bytes=44 | inc esp | data
    - 起点 0x00668bd0 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00668bd1 | bytes=7468 | je 0x668c3b | data
- 命中#137 @ file 0x00279d6d / VA 0x00679d6d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679d65 | bytes=8d4c245c | lea ecx, [esp + 0x5c] | data
    - 起点 0x00679d66 | bytes=4c | dec esp | data
    - 起点 0x00679d67 | bytes=245c | and al, 0x5c | data
    - 起点 0x00679d68 | bytes=5c | pop esp | data
    - 起点 0x00679d69 | bytes=c744245c68167e00 | mov dword ptr [esp + 0x5c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679d6a | bytes=44 | inc esp | data
    - 起点 0x00679d6b | bytes=245c | and al, 0x5c | data
    - 起点 0x00679d6c | bytes=5c | pop esp | data
- 命中#138 @ file 0x00279e7c / VA 0x00679e7c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679e74 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00679e75 | bytes=4c | dec esp | data
    - 起点 0x00679e76 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00679e77 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00679e78 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679e79 | bytes=44 | inc esp | data
    - 起点 0x00679e7a | bytes=2468 | and al, 0x68 | data
    - 起点 0x00679e7b | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#139 @ file 0x00279f33 / VA 0x00679f33 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00679f2b | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x00679f2c | bytes=4c | dec esp | data
    - 起点 0x00679f2d | bytes=2400 | and al, 0 | data
    - 起点 0x00679f2e | bytes=00c7 | add bh, al | data
    - 起点 0x00679f2f | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00679f30 | bytes=44 | inc esp | data
    - 起点 0x00679f31 | bytes=2400 | and al, 0 | data
    - 起点 0x00679f32 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#140 @ file 0x00283ce5 / VA 0x00683ce5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00683cdd | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00683cde | bytes=4c | dec esp | data
    - 起点 0x00683cdf | bytes=2474 | and al, 0x74 | data
    - 起点 0x00683ce0 | bytes=74c7 | je 0x683ca9 | data
    - 起点 0x00683ce1 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00683ce2 | bytes=44 | inc esp | data
    - 起点 0x00683ce3 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00683ce4 | bytes=7468 | je 0x683d4e | data
- 命中#141 @ file 0x002867f7 / VA 0x006867f7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006867ef | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x006867f0 | bytes=4c | dec esp | data
    - 起点 0x006867f1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x006867f2 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x006867f3 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006867f4 | bytes=44 | inc esp | data
    - 起点 0x006867f5 | bytes=2468 | and al, 0x68 | data
    - 起点 0x006867f6 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#142 @ file 0x0028686f / VA 0x0068686f / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00686867 | bytes=8d4c2470 | lea ecx, [esp + 0x70] | data
    - 起点 0x00686868 | bytes=4c | dec esp | data
    - 起点 0x00686869 | bytes=2470 | and al, 0x70 | data
    - 起点 0x0068686a | bytes=70c7 | jo 0x686833 | data
    - 起点 0x0068686b | bytes=c744247068167e00 | mov dword ptr [esp + 0x70], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0068686c | bytes=44 | inc esp | data
    - 起点 0x0068686d | bytes=2470 | and al, 0x70 | data
    - 起点 0x0068686e | bytes=7068 | jo 0x6868d8 | data
- 命中#143 @ file 0x002875d2 / VA 0x006875d2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006875ca | bytes=00c7 | add bh, al | data
    - 起点 0x006875cb | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006875cc | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x006875cd | bytes=2484 | and al, 0x84 | data
    - 起点 0x006875ce | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x006875cf | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x006875d0 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x006875d1 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#144 @ file 0x00287905 / VA 0x00687905 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006878fd | bytes=00c7 | add bh, al | data
    - 起点 0x006878fe | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006878ff | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00687900 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00687901 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00687902 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687903 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687904 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#145 @ file 0x00287cb5 / VA 0x00687cb5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687cad | bytes=00c7 | add bh, al | data
    - 起点 0x00687cae | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687caf | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00687cb0 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00687cb1 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00687cb2 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687cb3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00687cb4 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#146 @ file 0x00287d68 / VA 0x00687d68 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687d60 | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x00687d61 | bytes=4c | dec esp | data
    - 起点 0x00687d62 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687d63 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x00687d64 | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687d65 | bytes=44 | inc esp | data
    - 起点 0x00687d66 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687d67 | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#147 @ file 0x00287db5 / VA 0x00687db5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00687dad | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x00687dae | bytes=4c | dec esp | data
    - 起点 0x00687daf | bytes=246c | and al, 0x6c | data
    - 起点 0x00687db0 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x00687db1 | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00687db2 | bytes=44 | inc esp | data
    - 起点 0x00687db3 | bytes=246c | and al, 0x6c | data
    - 起点 0x00687db4 | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#148 @ file 0x0028eb7a / VA 0x0068eb7a / .text: 分类集合={ `data`, `disasm_ambiguity`, `mov [reg/mem],imm(c6/c7=0xc7)`, `mov [reg/mem],imm(other-opcode)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0068eb72 | bytes=8d4c2464 | lea ecx, [esp + 0x64] | data
    - 起点 0x0068eb73 | bytes=4c | dec esp | data
    - 起点 0x0068eb74 | bytes=2464 | and al, 0x64 | data
    - 起点 0x0068eb75 | bytes=64c744246468167e00 | mov dword ptr fs:[esp + 0x64], 0x7e1668 | mov [reg/mem],imm(other-opcode)
    - 起点 0x0068eb76 | bytes=c744246468167e00 | mov dword ptr [esp + 0x64], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0068eb77 | bytes=44 | inc esp | data
    - 起点 0x0068eb78 | bytes=2464 | and al, 0x64 | data
    - 起点 0x0068eb79 | bytes=6468167e00e8 | push 0xe8007e16 | disasm_ambiguity
- 命中#149 @ file 0x00290791 / VA 0x00690791 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690789 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x0069078a | bytes=4c | dec esp | data
    - 起点 0x0069078b | bytes=2400 | and al, 0 | data
    - 起点 0x0069078c | bytes=00c7 | add bh, al | data
    - 起点 0x0069078d | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069078e | bytes=44 | inc esp | data
    - 起点 0x0069078f | bytes=2400 | and al, 0 | data
    - 起点 0x00690790 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#150 @ file 0x00290aaa / VA 0x00690aaa / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690aa2 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00690aa3 | bytes=4c | dec esp | data
    - 起点 0x00690aa4 | bytes=2408 | and al, 8 | data
    - 起点 0x00690aa5 | bytes=08c7 | or bh, al | data
    - 起点 0x00690aa6 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00690aa7 | bytes=44 | inc esp | data
    - 起点 0x00690aa8 | bytes=2408 | and al, 8 | data
    - 起点 0x00690aa9 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#151 @ file 0x00290b7a / VA 0x00690b7a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00690b72 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x00690b73 | bytes=4c | dec esp | data
    - 起点 0x00690b74 | bytes=2408 | and al, 8 | data
    - 起点 0x00690b75 | bytes=08c7 | or bh, al | data
    - 起点 0x00690b76 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00690b77 | bytes=44 | inc esp | data
    - 起点 0x00690b78 | bytes=2408 | and al, 8 | data
    - 起点 0x00690b79 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#152 @ file 0x002947d3 / VA 0x006947d3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006947cb | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x006947cc | bytes=4c | dec esp | data
    - 起点 0x006947cd | bytes=2444 | and al, 0x44 | data
    - 起点 0x006947ce | bytes=44 | inc esp | data
    - 起点 0x006947cf | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006947d0 | bytes=44 | inc esp | data
    - 起点 0x006947d1 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006947d2 | bytes=44 | inc esp | data
- 命中#153 @ file 0x00294af1 / VA 0x00694af1 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00694ae9 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00694aea | bytes=4c | dec esp | data
    - 起点 0x00694aeb | bytes=2444 | and al, 0x44 | data
    - 起点 0x00694aec | bytes=44 | inc esp | data
    - 起点 0x00694aed | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00694aee | bytes=44 | inc esp | data
    - 起点 0x00694aef | bytes=2444 | and al, 0x44 | data
    - 起点 0x00694af0 | bytes=44 | inc esp | data
- 命中#154 @ file 0x002951cb / VA 0x006951cb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006951c3 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x006951c4 | bytes=4c | dec esp | data
    - 起点 0x006951c5 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006951c6 | bytes=44 | inc esp | data
    - 起点 0x006951c7 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006951c8 | bytes=44 | inc esp | data
    - 起点 0x006951c9 | bytes=2444 | and al, 0x44 | data
    - 起点 0x006951ca | bytes=44 | inc esp | data
- 命中#155 @ file 0x002953e6 / VA 0x006953e6 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006953de | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x006953df | bytes=4c | dec esp | data
    - 起点 0x006953e0 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006953e1 | bytes=60 | pushal  | data
    - 起点 0x006953e2 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006953e3 | bytes=44 | inc esp | data
    - 起点 0x006953e4 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006953e5 | bytes=60 | pushal  | data
- 命中#156 @ file 0x00295439 / VA 0x00695439 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00695431 | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x00695432 | bytes=4c | dec esp | data
    - 起点 0x00695433 | bytes=2460 | and al, 0x60 | data
    - 起点 0x00695434 | bytes=60 | pushal  | data
    - 起点 0x00695435 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00695436 | bytes=44 | inc esp | data
    - 起点 0x00695437 | bytes=2460 | and al, 0x60 | data
    - 起点 0x00695438 | bytes=60 | pushal  | data
- 命中#157 @ file 0x002954a7 / VA 0x006954a7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069549f | bytes=8d4c2460 | lea ecx, [esp + 0x60] | data
    - 起点 0x006954a0 | bytes=4c | dec esp | data
    - 起点 0x006954a1 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006954a2 | bytes=60 | pushal  | data
    - 起点 0x006954a3 | bytes=c744246068167e00 | mov dword ptr [esp + 0x60], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006954a4 | bytes=44 | inc esp | data
    - 起点 0x006954a5 | bytes=2460 | and al, 0x60 | data
    - 起点 0x006954a6 | bytes=60 | pushal  | data
- 命中#158 @ file 0x00297a49 / VA 0x00697a49 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00697a41 | bytes=0b34da | or esi, dword ptr [edx + ebx*8] | data
    - 起点 0x00697a42 | bytes=34da | xor al, 0xda | data
    - 起点 0x00697a43 | bytes=<decode-fail> |   | data
    - 起点 0x00697a44 | bytes=ff8bcfc70768 | dec dword ptr [ebx + 0x6807c7cf] | data
    - 起点 0x00697a45 | bytes=8bcf | mov ecx, edi | data
    - 起点 0x00697a46 | bytes=cf | iretd  | data
    - 起点 0x00697a47 | bytes=c70768167e00 | mov dword ptr [edi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00697a48 | bytes=07 | pop es | data
- 命中#159 @ file 0x00298c95 / VA 0x00698c95 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00698c8d | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x00698c8e | bytes=4c | dec esp | data
    - 起点 0x00698c8f | bytes=2418 | and al, 0x18 | data
    - 起点 0x00698c90 | bytes=18c7 | sbb bh, al | data
    - 起点 0x00698c91 | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00698c92 | bytes=44 | inc esp | data
    - 起点 0x00698c93 | bytes=2418 | and al, 0x18 | data
    - 起点 0x00698c94 | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#160 @ file 0x00299967 / VA 0x00699967 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069995f | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x00699960 | bytes=4c | dec esp | data
    - 起点 0x00699961 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00699962 | bytes=20c7 | and bh, al | data
    - 起点 0x00699963 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00699964 | bytes=44 | inc esp | data
    - 起点 0x00699965 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00699966 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#161 @ file 0x0029a1ce / VA 0x0069a1ce / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069a1c6 | bytes=8d4c246c | lea ecx, [esp + 0x6c] | data
    - 起点 0x0069a1c7 | bytes=4c | dec esp | data
    - 起点 0x0069a1c8 | bytes=246c | and al, 0x6c | data
    - 起点 0x0069a1c9 | bytes=6c | insb byte ptr es:[edi], dx | data
    - 起点 0x0069a1ca | bytes=c744246c68167e00 | mov dword ptr [esp + 0x6c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069a1cb | bytes=44 | inc esp | data
    - 起点 0x0069a1cc | bytes=246c | and al, 0x6c | data
    - 起点 0x0069a1cd | bytes=6c | insb byte ptr es:[edi], dx | data
- 命中#162 @ file 0x0029a95a / VA 0x0069a95a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069a952 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0069a953 | bytes=4c | dec esp | data
    - 起点 0x0069a954 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0069a955 | bytes=50 | push eax | data
    - 起点 0x0069a956 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069a957 | bytes=44 | inc esp | data
    - 起点 0x0069a958 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0069a959 | bytes=50 | push eax | data
- 命中#163 @ file 0x0029e0e5 / VA 0x0069e0e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e0dd | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0069e0de | bytes=4c | dec esp | data
    - 起点 0x0069e0df | bytes=2404 | and al, 4 | data
    - 起点 0x0069e0e0 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x0069e0e1 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e0e2 | bytes=44 | inc esp | data
    - 起点 0x0069e0e3 | bytes=2404 | and al, 4 | data
    - 起点 0x0069e0e4 | bytes=0468 | add al, 0x68 | data
- 命中#164 @ file 0x0029e4e5 / VA 0x0069e4e5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e4dd | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x0069e4de | bytes=4c | dec esp | data
    - 起点 0x0069e4df | bytes=2408 | and al, 8 | data
    - 起点 0x0069e4e0 | bytes=08c7 | or bh, al | data
    - 起点 0x0069e4e1 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e4e2 | bytes=44 | inc esp | data
    - 起点 0x0069e4e3 | bytes=2408 | and al, 8 | data
    - 起点 0x0069e4e4 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#165 @ file 0x0029e6ef / VA 0x0069e6ef / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e6e7 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0069e6e8 | bytes=4c | dec esp | data
    - 起点 0x0069e6e9 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0069e6ea | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0069e6eb | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e6ec | bytes=44 | inc esp | data
    - 起点 0x0069e6ed | bytes=2414 | and al, 0x14 | data
    - 起点 0x0069e6ee | bytes=1468 | adc al, 0x68 | data
- 命中#166 @ file 0x0029e725 / VA 0x0069e725 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e71d | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x0069e71e | bytes=4c | dec esp | data
    - 起点 0x0069e71f | bytes=240c | and al, 0xc | data
    - 起点 0x0069e720 | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x0069e721 | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e722 | bytes=44 | inc esp | data
    - 起点 0x0069e723 | bytes=240c | and al, 0xc | data
    - 起点 0x0069e724 | bytes=0c68 | or al, 0x68 | data
- 命中#167 @ file 0x0029e795 / VA 0x0069e795 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0069e78d | bytes=8d4c2404 | lea ecx, [esp + 4] | data
    - 起点 0x0069e78e | bytes=4c | dec esp | data
    - 起点 0x0069e78f | bytes=2404 | and al, 4 | data
    - 起点 0x0069e790 | bytes=04c7 | add al, 0xc7 | data
    - 起点 0x0069e791 | bytes=c744240468167e00 | mov dword ptr [esp + 4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0069e792 | bytes=44 | inc esp | data
    - 起点 0x0069e793 | bytes=2404 | and al, 4 | data
    - 起点 0x0069e794 | bytes=0468 | add al, 0x68 | data
- 命中#168 @ file 0x002b5522 / VA 0x006b5522 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006b551a | bytes=8d4c240c | lea ecx, [esp + 0xc] | data
    - 起点 0x006b551b | bytes=4c | dec esp | data
    - 起点 0x006b551c | bytes=240c | and al, 0xc | data
    - 起点 0x006b551d | bytes=0cc7 | or al, 0xc7 | data
    - 起点 0x006b551e | bytes=c744240c68167e00 | mov dword ptr [esp + 0xc], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006b551f | bytes=44 | inc esp | data
    - 起点 0x006b5520 | bytes=240c | and al, 0xc | data
    - 起点 0x006b5521 | bytes=0c68 | or al, 0x68 | data
- 命中#169 @ file 0x002b9d84 / VA 0x006b9d84 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006b9d7c | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x006b9d7d | bytes=4c | dec esp | data
    - 起点 0x006b9d7e | bytes=2448 | and al, 0x48 | data
    - 起点 0x006b9d7f | bytes=48 | dec eax | data
    - 起点 0x006b9d80 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006b9d81 | bytes=44 | inc esp | data
    - 起点 0x006b9d82 | bytes=2448 | and al, 0x48 | data
    - 起点 0x006b9d83 | bytes=48 | dec eax | data
- 命中#170 @ file 0x002ba0fe / VA 0x006ba0fe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006ba0f6 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x006ba0f7 | bytes=4c | dec esp | data
    - 起点 0x006ba0f8 | bytes=2448 | and al, 0x48 | data
    - 起点 0x006ba0f9 | bytes=48 | dec eax | data
    - 起点 0x006ba0fa | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006ba0fb | bytes=44 | inc esp | data
    - 起点 0x006ba0fc | bytes=2448 | and al, 0x48 | data
    - 起点 0x006ba0fd | bytes=48 | dec eax | data
- 命中#171 @ file 0x002c9c02 / VA 0x006c9c02 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006c9bfa | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x006c9bfb | bytes=4c | dec esp | data
    - 起点 0x006c9bfc | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9bfd | bytes=20c7 | and bh, al | data
    - 起点 0x006c9bfe | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006c9bff | bytes=44 | inc esp | data
    - 起点 0x006c9c00 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c01 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#172 @ file 0x002c9c47 / VA 0x006c9c47 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x006c9c3f | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x006c9c40 | bytes=4c | dec esp | data
    - 起点 0x006c9c41 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c42 | bytes=20c7 | and bh, al | data
    - 起点 0x006c9c43 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x006c9c44 | bytes=44 | inc esp | data
    - 起点 0x006c9c45 | bytes=2420 | and al, 0x20 | data
    - 起点 0x006c9c46 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#173 @ file 0x0031dd5a / VA 0x0071dd5a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0071dd52 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0071dd53 | bytes=4c | dec esp | data
    - 起点 0x0071dd54 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0071dd55 | bytes=10c7 | adc bh, al | data
    - 起点 0x0071dd56 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0071dd57 | bytes=44 | inc esp | data
    - 起点 0x0071dd58 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0071dd59 | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#174 @ file 0x00320919 / VA 0x00720919 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00720911 | bytes=8d4c2438 | lea ecx, [esp + 0x38] | data
    - 起点 0x00720912 | bytes=4c | dec esp | data
    - 起点 0x00720913 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00720914 | bytes=38c7 | cmp bh, al | data
    - 起点 0x00720915 | bytes=c744243868167e00 | mov dword ptr [esp + 0x38], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00720916 | bytes=44 | inc esp | data
    - 起点 0x00720917 | bytes=2438 | and al, 0x38 | data
    - 起点 0x00720918 | bytes=386816 | cmp byte ptr [eax + 0x16], ch | data
- 命中#175 @ file 0x0032aefe / VA 0x0072aefe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0072aef6 | bytes=8d4c2414 | lea ecx, [esp + 0x14] | data
    - 起点 0x0072aef7 | bytes=4c | dec esp | data
    - 起点 0x0072aef8 | bytes=2414 | and al, 0x14 | data
    - 起点 0x0072aef9 | bytes=14c7 | adc al, 0xc7 | data
    - 起点 0x0072aefa | bytes=c744241468167e00 | mov dword ptr [esp + 0x14], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0072aefb | bytes=44 | inc esp | data
    - 起点 0x0072aefc | bytes=2414 | and al, 0x14 | data
    - 起点 0x0072aefd | bytes=1468 | adc al, 0x68 | data
- 命中#176 @ file 0x003347f8 / VA 0x007347f8 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007347f0 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x007347f1 | bytes=4c | dec esp | data
    - 起点 0x007347f2 | bytes=2420 | and al, 0x20 | data
    - 起点 0x007347f3 | bytes=20c7 | and bh, al | data
    - 起点 0x007347f4 | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007347f5 | bytes=44 | inc esp | data
    - 起点 0x007347f6 | bytes=2420 | and al, 0x20 | data
    - 起点 0x007347f7 | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#177 @ file 0x0033493e / VA 0x0073493e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734936 | bytes=8d4c2420 | lea ecx, [esp + 0x20] | data
    - 起点 0x00734937 | bytes=4c | dec esp | data
    - 起点 0x00734938 | bytes=2420 | and al, 0x20 | data
    - 起点 0x00734939 | bytes=20c7 | and bh, al | data
    - 起点 0x0073493a | bytes=c744242068167e00 | mov dword ptr [esp + 0x20], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0073493b | bytes=44 | inc esp | data
    - 起点 0x0073493c | bytes=2420 | and al, 0x20 | data
    - 起点 0x0073493d | bytes=206816 | and byte ptr [eax + 0x16], ch | data
- 命中#178 @ file 0x00334cd0 / VA 0x00734cd0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734cc8 | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x00734cc9 | bytes=4c | dec esp | data
    - 起点 0x00734cca | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734ccb | bytes=28c7 | sub bh, al | data
    - 起点 0x00734ccc | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00734ccd | bytes=44 | inc esp | data
    - 起点 0x00734cce | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734ccf | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#179 @ file 0x00334d0c / VA 0x00734d0c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00734d04 | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x00734d05 | bytes=4c | dec esp | data
    - 起点 0x00734d06 | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734d07 | bytes=28c7 | sub bh, al | data
    - 起点 0x00734d08 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00734d09 | bytes=44 | inc esp | data
    - 起点 0x00734d0a | bytes=2428 | and al, 0x28 | data
    - 起点 0x00734d0b | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#180 @ file 0x0034b5fe / VA 0x0074b5fe / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0074b5f6 | bytes=8d4c2418 | lea ecx, [esp + 0x18] | data
    - 起点 0x0074b5f7 | bytes=4c | dec esp | data
    - 起点 0x0074b5f8 | bytes=2418 | and al, 0x18 | data
    - 起点 0x0074b5f9 | bytes=18c7 | sbb bh, al | data
    - 起点 0x0074b5fa | bytes=c744241868167e00 | mov dword ptr [esp + 0x18], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0074b5fb | bytes=44 | inc esp | data
    - 起点 0x0074b5fc | bytes=2418 | and al, 0x18 | data
    - 起点 0x0074b5fd | bytes=186816 | sbb byte ptr [eax + 0x16], ch | data
- 命中#181 @ file 0x00359534 / VA 0x00759534 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0075952c | bytes=2019 | and byte ptr [ecx], bl | data
    - 起点 0x0075952d | bytes=19ce | sbb esi, ecx | data
    - 起点 0x0075952e | bytes=ce | into  | data
    - 起点 0x0075952f | bytes=ff8bcec70668 | dec dword ptr [ebx + 0x6806c7ce] | data
    - 起点 0x00759530 | bytes=8bce | mov ecx, esi | data
    - 起点 0x00759531 | bytes=ce | into  | data
    - 起点 0x00759532 | bytes=c70668167e00 | mov dword ptr [esi], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00759533 | bytes=06 | push es | data
- 命中#182 @ file 0x00364af7 / VA 0x00764af7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764aef | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00764af0 | bytes=4c | dec esp | data
    - 起点 0x00764af1 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764af2 | bytes=4c | dec esp | data
    - 起点 0x00764af3 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764af4 | bytes=44 | inc esp | data
    - 起点 0x00764af5 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764af6 | bytes=4c | dec esp | data
- 命中#183 @ file 0x00364b13 / VA 0x00764b13 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764b0b | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x00764b0c | bytes=4c | dec esp | data
    - 起点 0x00764b0d | bytes=244c | and al, 0x4c | data
    - 起点 0x00764b0e | bytes=4c | dec esp | data
    - 起点 0x00764b0f | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764b10 | bytes=44 | inc esp | data
    - 起点 0x00764b11 | bytes=244c | and al, 0x4c | data
    - 起点 0x00764b12 | bytes=4c | dec esp | data
- 命中#184 @ file 0x00364f12 / VA 0x00764f12 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00764f0a | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x00764f0b | bytes=4c | dec esp | data
    - 起点 0x00764f0c | bytes=2474 | and al, 0x74 | data
    - 起点 0x00764f0d | bytes=74c7 | je 0x764ed6 | data
    - 起点 0x00764f0e | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00764f0f | bytes=44 | inc esp | data
    - 起点 0x00764f10 | bytes=2474 | and al, 0x74 | data
    - 起点 0x00764f11 | bytes=7468 | je 0x764f7b | data
- 命中#185 @ file 0x003650ed / VA 0x007650ed / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007650e5 | bytes=8d4c2458 | lea ecx, [esp + 0x58] | data
    - 起点 0x007650e6 | bytes=4c | dec esp | data
    - 起点 0x007650e7 | bytes=2458 | and al, 0x58 | data
    - 起点 0x007650e8 | bytes=58 | pop eax | data
    - 起点 0x007650e9 | bytes=c744245868167e00 | mov dword ptr [esp + 0x58], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007650ea | bytes=44 | inc esp | data
    - 起点 0x007650eb | bytes=2458 | and al, 0x58 | data
    - 起点 0x007650ec | bytes=58 | pop eax | data
- 命中#186 @ file 0x003651a2 / VA 0x007651a2 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076519a | bytes=00c7 | add bh, al | data
    - 起点 0x0076519b | bytes=c78424b000000068167e00 | mov dword ptr [esp + 0xb0], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076519c | bytes=8424b0 | test byte ptr [eax + esi*4], ah | data
    - 起点 0x0076519d | bytes=24b0 | and al, 0xb0 | data
    - 起点 0x0076519e | bytes=b000 | mov al, 0 | data
    - 起点 0x0076519f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x007651a0 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x007651a1 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#187 @ file 0x0036529e / VA 0x0076529e / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00765296 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00765297 | bytes=4c | dec esp | data
    - 起点 0x00765298 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00765299 | bytes=54 | push esp | data
    - 起点 0x0076529a | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076529b | bytes=44 | inc esp | data
    - 起点 0x0076529c | bytes=2454 | and al, 0x54 | data
    - 起点 0x0076529d | bytes=54 | push esp | data
- 命中#188 @ file 0x0036535d / VA 0x0076535d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00765355 | bytes=00c7 | add bh, al | data
    - 起点 0x00765356 | bytes=c78424ac00000068167e00 | mov dword ptr [esp + 0xac], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00765357 | bytes=8424ac | test byte ptr [esp + ebp*4], ah | data
    - 起点 0x00765358 | bytes=24ac | and al, 0xac | data
    - 起点 0x00765359 | bytes=ac | lodsb al, byte ptr [esi] | data
    - 起点 0x0076535a | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0076535b | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0076535c | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#189 @ file 0x003654ed / VA 0x007654ed / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007654e5 | bytes=8d4c244c | lea ecx, [esp + 0x4c] | data
    - 起点 0x007654e6 | bytes=4c | dec esp | data
    - 起点 0x007654e7 | bytes=244c | and al, 0x4c | data
    - 起点 0x007654e8 | bytes=4c | dec esp | data
    - 起点 0x007654e9 | bytes=c744244c68167e00 | mov dword ptr [esp + 0x4c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007654ea | bytes=44 | inc esp | data
    - 起点 0x007654eb | bytes=244c | and al, 0x4c | data
    - 起点 0x007654ec | bytes=4c | dec esp | data
- 命中#190 @ file 0x00365562 / VA 0x00765562 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076555a | bytes=00c7 | add bh, al | data
    - 起点 0x0076555b | bytes=c78424a400000068167e00 | mov dword ptr [esp + 0xa4], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076555c | bytes=8424a4 | test byte ptr [esp], ah | data
    - 起点 0x0076555d | bytes=24a4 | and al, 0xa4 | data
    - 起点 0x0076555e | bytes=a4 | movsb byte ptr es:[edi], byte ptr [esi] | data
    - 起点 0x0076555f | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00765560 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00765561 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#191 @ file 0x003655ee / VA 0x007655ee / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007655e6 | bytes=8d4c2400 | lea ecx, [esp] | data
    - 起点 0x007655e7 | bytes=4c | dec esp | data
    - 起点 0x007655e8 | bytes=2400 | and al, 0 | data
    - 起点 0x007655e9 | bytes=00c7 | add bh, al | data
    - 起点 0x007655ea | bytes=c744240068167e00 | mov dword ptr [esp], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007655eb | bytes=44 | inc esp | data
    - 起点 0x007655ec | bytes=2400 | and al, 0 | data
    - 起点 0x007655ed | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#192 @ file 0x00368f16 / VA 0x00768f16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00768f0e | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x00768f0f | bytes=4c | dec esp | data
    - 起点 0x00768f10 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00768f11 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x00768f12 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00768f13 | bytes=44 | inc esp | data
    - 起点 0x00768f14 | bytes=2468 | and al, 0x68 | data
    - 起点 0x00768f15 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#193 @ file 0x00369114 / VA 0x00769114 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076910c | bytes=8d4c242c | lea ecx, [esp + 0x2c] | data
    - 起点 0x0076910d | bytes=4c | dec esp | data
    - 起点 0x0076910e | bytes=242c | and al, 0x2c | data
    - 起点 0x0076910f | bytes=2cc7 | sub al, 0xc7 | data
    - 起点 0x00769110 | bytes=c744242c68167e00 | mov dword ptr [esp + 0x2c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00769111 | bytes=44 | inc esp | data
    - 起点 0x00769112 | bytes=242c | and al, 0x2c | data
    - 起点 0x00769113 | bytes=2c68 | sub al, 0x68 | data
- 命中#194 @ file 0x0036c6ba / VA 0x0076c6ba / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076c6b2 | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x0076c6b3 | bytes=4c | dec esp | data
    - 起点 0x0076c6b4 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0076c6b5 | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x0076c6b6 | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076c6b7 | bytes=44 | inc esp | data
    - 起点 0x0076c6b8 | bytes=2468 | and al, 0x68 | data
    - 起点 0x0076c6b9 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#195 @ file 0x0036d759 / VA 0x0076d759 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076d751 | bytes=8d4c2474 | lea ecx, [esp + 0x74] | data
    - 起点 0x0076d752 | bytes=4c | dec esp | data
    - 起点 0x0076d753 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0076d754 | bytes=74c7 | je 0x76d71d | data
    - 起点 0x0076d755 | bytes=c744247468167e00 | mov dword ptr [esp + 0x74], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076d756 | bytes=44 | inc esp | data
    - 起点 0x0076d757 | bytes=2474 | and al, 0x74 | data
    - 起点 0x0076d758 | bytes=7468 | je 0x76d7c2 | data
- 命中#196 @ file 0x0036fc3c / VA 0x0076fc3c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076fc34 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0076fc35 | bytes=4c | dec esp | data
    - 起点 0x0076fc36 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fc37 | bytes=10c7 | adc bh, al | data
    - 起点 0x0076fc38 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076fc39 | bytes=44 | inc esp | data
    - 起点 0x0076fc3a | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fc3b | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#197 @ file 0x0036fcfc / VA 0x0076fcfc / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0076fcf4 | bytes=8d4c2410 | lea ecx, [esp + 0x10] | data
    - 起点 0x0076fcf5 | bytes=4c | dec esp | data
    - 起点 0x0076fcf6 | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fcf7 | bytes=10c7 | adc bh, al | data
    - 起点 0x0076fcf8 | bytes=c744241068167e00 | mov dword ptr [esp + 0x10], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0076fcf9 | bytes=44 | inc esp | data
    - 起点 0x0076fcfa | bytes=2410 | and al, 0x10 | data
    - 起点 0x0076fcfb | bytes=106816 | adc byte ptr [eax + 0x16], ch | data
- 命中#198 @ file 0x00378481 / VA 0x00778481 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778479 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x0077847a | bytes=4c | dec esp | data
    - 起点 0x0077847b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077847c | bytes=44 | inc esp | data
    - 起点 0x0077847d | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077847e | bytes=44 | inc esp | data
    - 起点 0x0077847f | bytes=2444 | and al, 0x44 | data
    - 起点 0x00778480 | bytes=44 | inc esp | data
- 命中#199 @ file 0x003789e3 / VA 0x007789e3 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)`, `push imm` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007789db | bytes=8d4c2468 | lea ecx, [esp + 0x68] | data
    - 起点 0x007789dc | bytes=4c | dec esp | data
    - 起点 0x007789dd | bytes=2468 | and al, 0x68 | data
    - 起点 0x007789de | bytes=68c7442468 | push 0x682444c7 | data
    - 起点 0x007789df | bytes=c744246868167e00 | mov dword ptr [esp + 0x68], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007789e0 | bytes=44 | inc esp | data
    - 起点 0x007789e1 | bytes=2468 | and al, 0x68 | data
    - 起点 0x007789e2 | bytes=6868167e00 | push 0x7e1668 | push imm
- 命中#200 @ file 0x00378aa6 / VA 0x00778aa6 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778a9e | bytes=00c7 | add bh, al | data
    - 起点 0x00778a9f | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778aa0 | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00778aa1 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00778aa2 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00778aa3 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778aa4 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778aa5 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#201 @ file 0x00378b8a / VA 0x00778b8a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778b82 | bytes=00c7 | add bh, al | data
    - 起点 0x00778b83 | bytes=c784248400000068167e00 | mov dword ptr [esp + 0x84], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778b84 | bytes=842484 | test byte ptr [esp + eax*4], ah | data
    - 起点 0x00778b85 | bytes=2484 | and al, 0x84 | data
    - 起点 0x00778b86 | bytes=8400 | test byte ptr [eax], al | data
    - 起点 0x00778b87 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778b88 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778b89 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#202 @ file 0x00378f16 / VA 0x00778f16 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00778f0e | bytes=00c7 | add bh, al | data
    - 起点 0x00778f0f | bytes=c784248800000068167e00 | mov dword ptr [esp + 0x88], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00778f10 | bytes=842488 | test byte ptr [eax + ecx*4], ah | data
    - 起点 0x00778f11 | bytes=2488 | and al, 0x88 | data
    - 起点 0x00778f12 | bytes=8800 | mov byte ptr [eax], al | data
    - 起点 0x00778f13 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778f14 | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x00778f15 | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#203 @ file 0x0037975d / VA 0x0077975d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779755 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779756 | bytes=4c | dec esp | data
    - 起点 0x00779757 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779758 | bytes=44 | inc esp | data
    - 起点 0x00779759 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077975a | bytes=44 | inc esp | data
    - 起点 0x0077975b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077975c | bytes=44 | inc esp | data
- 命中#204 @ file 0x00379813 / VA 0x00779813 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077980b | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x0077980c | bytes=4c | dec esp | data
    - 起点 0x0077980d | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077980e | bytes=44 | inc esp | data
    - 起点 0x0077980f | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779810 | bytes=44 | inc esp | data
    - 起点 0x00779811 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779812 | bytes=44 | inc esp | data
- 命中#205 @ file 0x0037992d / VA 0x0077992d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779925 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x00779926 | bytes=4c | dec esp | data
    - 起点 0x00779927 | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779928 | bytes=48 | dec eax | data
    - 起点 0x00779929 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077992a | bytes=44 | inc esp | data
    - 起点 0x0077992b | bytes=2448 | and al, 0x48 | data
    - 起点 0x0077992c | bytes=48 | dec eax | data
- 命中#206 @ file 0x0037996d / VA 0x0077996d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779965 | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779966 | bytes=4c | dec esp | data
    - 起点 0x00779967 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779968 | bytes=44 | inc esp | data
    - 起点 0x00779969 | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077996a | bytes=44 | inc esp | data
    - 起点 0x0077996b | bytes=2444 | and al, 0x44 | data
    - 起点 0x0077996c | bytes=44 | inc esp | data
- 命中#207 @ file 0x00379a23 / VA 0x00779a23 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779a1b | bytes=8d4c2444 | lea ecx, [esp + 0x44] | data
    - 起点 0x00779a1c | bytes=4c | dec esp | data
    - 起点 0x00779a1d | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779a1e | bytes=44 | inc esp | data
    - 起点 0x00779a1f | bytes=c744244468167e00 | mov dword ptr [esp + 0x44], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779a20 | bytes=44 | inc esp | data
    - 起点 0x00779a21 | bytes=2444 | and al, 0x44 | data
    - 起点 0x00779a22 | bytes=44 | inc esp | data
- 命中#208 @ file 0x00379b3d / VA 0x00779b3d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779b35 | bytes=8d4c2448 | lea ecx, [esp + 0x48] | data
    - 起点 0x00779b36 | bytes=4c | dec esp | data
    - 起点 0x00779b37 | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779b38 | bytes=48 | dec eax | data
    - 起点 0x00779b39 | bytes=c744244868167e00 | mov dword ptr [esp + 0x48], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779b3a | bytes=44 | inc esp | data
    - 起点 0x00779b3b | bytes=2448 | and al, 0x48 | data
    - 起点 0x00779b3c | bytes=48 | dec eax | data
- 命中#209 @ file 0x00379c7a / VA 0x00779c7a / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779c72 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00779c73 | bytes=4c | dec esp | data
    - 起点 0x00779c74 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779c75 | bytes=54 | push esp | data
    - 起点 0x00779c76 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779c77 | bytes=44 | inc esp | data
    - 起点 0x00779c78 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779c79 | bytes=54 | push esp | data
- 命中#210 @ file 0x00379dbb / VA 0x00779dbb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779db3 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x00779db4 | bytes=4c | dec esp | data
    - 起点 0x00779db5 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00779db6 | bytes=50 | push eax | data
    - 起点 0x00779db7 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779db8 | bytes=44 | inc esp | data
    - 起点 0x00779db9 | bytes=2450 | and al, 0x50 | data
    - 起点 0x00779dba | bytes=50 | push eax | data
- 命中#211 @ file 0x00379efa / VA 0x00779efa / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00779ef2 | bytes=8d4c2454 | lea ecx, [esp + 0x54] | data
    - 起点 0x00779ef3 | bytes=4c | dec esp | data
    - 起点 0x00779ef4 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779ef5 | bytes=54 | push esp | data
    - 起点 0x00779ef6 | bytes=c744245468167e00 | mov dword ptr [esp + 0x54], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x00779ef7 | bytes=44 | inc esp | data
    - 起点 0x00779ef8 | bytes=2454 | and al, 0x54 | data
    - 起点 0x00779ef9 | bytes=54 | push esp | data
- 命中#212 @ file 0x0037a03b / VA 0x0077a03b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077a033 | bytes=8d4c2450 | lea ecx, [esp + 0x50] | data
    - 起点 0x0077a034 | bytes=4c | dec esp | data
    - 起点 0x0077a035 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0077a036 | bytes=50 | push eax | data
    - 起点 0x0077a037 | bytes=c744245068167e00 | mov dword ptr [esp + 0x50], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077a038 | bytes=44 | inc esp | data
    - 起点 0x0077a039 | bytes=2450 | and al, 0x50 | data
    - 起点 0x0077a03a | bytes=50 | push eax | data
- 命中#213 @ file 0x0037a47b / VA 0x0077a47b / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x0077a473 | bytes=8d4c245c | lea ecx, [esp + 0x5c] | data
    - 起点 0x0077a474 | bytes=4c | dec esp | data
    - 起点 0x0077a475 | bytes=245c | and al, 0x5c | data
    - 起点 0x0077a476 | bytes=5c | pop esp | data
    - 起点 0x0077a477 | bytes=c744245c68167e00 | mov dword ptr [esp + 0x5c], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0077a478 | bytes=44 | inc esp | data
    - 起点 0x0077a479 | bytes=245c | and al, 0x5c | data
    - 起点 0x0077a47a | bytes=5c | pop esp | data
- 命中#214 @ file 0x003883a0 / VA 0x007883a0 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x00788398 | bytes=00c7 | add bh, al | data
    - 起点 0x00788399 | bytes=c784240801000068167e00 | mov dword ptr [esp + 0x108], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x0078839a | bytes=842408 | test byte ptr [eax + ecx], ah | data
    - 起点 0x0078839b | bytes=2408 | and al, 8 | data
    - 起点 0x0078839c | bytes=0801 | or byte ptr [ecx], al | data
    - 起点 0x0078839d | bytes=0100 | add dword ptr [eax], eax | data
    - 起点 0x0078839e | bytes=0000 | add byte ptr [eax], al | data
    - 起点 0x0078839f | bytes=006816 | add byte ptr [eax + 0x16], ch | data
- 命中#215 @ file 0x003af9e7 / VA 0x007af9e7 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007af9df | bytes=8d4c2428 | lea ecx, [esp + 0x28] | data
    - 起点 0x007af9e0 | bytes=4c | dec esp | data
    - 起点 0x007af9e1 | bytes=2428 | and al, 0x28 | data
    - 起点 0x007af9e2 | bytes=28c7 | sub bh, al | data
    - 起点 0x007af9e3 | bytes=c744242868167e00 | mov dword ptr [esp + 0x28], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007af9e4 | bytes=44 | inc esp | data
    - 起点 0x007af9e5 | bytes=2428 | and al, 0x28 | data
    - 起点 0x007af9e6 | bytes=286816 | sub byte ptr [eax + 0x16], ch | data
- 命中#216 @ file 0x003afc9c / VA 0x007afc9c / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afc94 | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afc95 | bytes=4c | dec esp | data
    - 起点 0x007afc96 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afc97 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afc98 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afc99 | bytes=44 | inc esp | data
    - 起点 0x007afc9a | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afc9b | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#217 @ file 0x003afd09 / VA 0x007afd09 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afd01 | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afd02 | bytes=4c | dec esp | data
    - 起点 0x007afd03 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd04 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afd05 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afd06 | bytes=44 | inc esp | data
    - 起点 0x007afd07 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd08 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#218 @ file 0x003afd76 / VA 0x007afd76 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afd6e | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afd6f | bytes=4c | dec esp | data
    - 起点 0x007afd70 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd71 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afd72 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afd73 | bytes=44 | inc esp | data
    - 起点 0x007afd74 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afd75 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#219 @ file 0x003afea5 / VA 0x007afea5 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007afe9d | bytes=8d4c2430 | lea ecx, [esp + 0x30] | data
    - 起点 0x007afe9e | bytes=4c | dec esp | data
    - 起点 0x007afe9f | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afea0 | bytes=30c7 | xor bh, al | data
    - 起点 0x007afea1 | bytes=c744243068167e00 | mov dword ptr [esp + 0x30], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007afea2 | bytes=44 | inc esp | data
    - 起点 0x007afea3 | bytes=2430 | and al, 0x30 | data
    - 起点 0x007afea4 | bytes=306816 | xor byte ptr [eax + 0x16], ch | data
- 命中#220 @ file 0x003b04eb / VA 0x007b04eb / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b04e3 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b04e4 | bytes=4c | dec esp | data
    - 起点 0x007b04e5 | bytes=2408 | and al, 8 | data
    - 起点 0x007b04e6 | bytes=08c7 | or bh, al | data
    - 起点 0x007b04e7 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b04e8 | bytes=44 | inc esp | data
    - 起点 0x007b04e9 | bytes=2408 | and al, 8 | data
    - 起点 0x007b04ea | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#221 @ file 0x003b0534 / VA 0x007b0534 / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b052c | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b052d | bytes=4c | dec esp | data
    - 起点 0x007b052e | bytes=2408 | and al, 8 | data
    - 起点 0x007b052f | bytes=08c7 | or bh, al | data
    - 起点 0x007b0530 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b0531 | bytes=44 | inc esp | data
    - 起点 0x007b0532 | bytes=2408 | and al, 8 | data
    - 起点 0x007b0533 | bytes=086816 | or byte ptr [eax + 0x16], ch | data
- 命中#222 @ file 0x003b057d / VA 0x007b057d / .text: 分类集合={ `data`, `mov [reg/mem],imm(c6/c7=0xc7)` }, 主分类=`mov [reg/mem],imm(c6/c7=0xc7)`
    - 起点 0x007b0575 | bytes=8d4c2408 | lea ecx, [esp + 8] | data
    - 起点 0x007b0576 | bytes=4c | dec esp | data
    - 起点 0x007b0577 | bytes=2408 | and al, 8 | data
    - 起点 0x007b0578 | bytes=08c7 | or bh, al | data
    - 起点 0x007b0579 | bytes=c744240868167e00 | mov dword ptr [esp + 8], 0x7e1668 | mov [reg/mem],imm(c6/c7=0xc7)
    - 起点 0x007b057a | bytes=44 | inc esp | data
    - 起点 0x007b057b | bytes=2408 | and al, 8 | data
    - 起点 0x007b057c | bytes=086816 | or byte ptr [eax + 0x16], ch | data

#### `7e3a2c00` target imm=0x007e3a2c | 口径=literal-VA | 映射 VA=0x00be3a2c | 全文件命中 0 处

| # | file_off | VA | section | 主分类 | 候选记录数 |
|---:|---:|---:|---|---|---:|


#### `7e3a2c00` target imm=0x007e3a2c | 口径=RVA→VA | 映射 VA=0x00be3a2c | 全文件命中 0 处

| # | file_off | VA | section | 主分类 | 候选记录数 |
|---:|---:|---:|---|---|---:|


#### 分类计数（按 target + 口径 + 主分类）

| target imm | 口径 | 分类 | 计数 |
|---|---|---|---:|
| 0x007e1668 | literal-VA | mov [reg/mem],imm(c6/c7=0xc7) | 200 |
| 0x007e1668 | literal-VA | 反汇编歧义 | 22 |
| 0x007e1668 | RVA→VA | mov [reg/mem],imm(c6/c7=0xc7) | 200 |
| 0x007e1668 | RVA→VA | 反汇编歧义 | 22 |

### 3. 已知写点 0x47aa3c / 0x47a9e3 字节与单指令复核

- VA 0x0047aa3c: bytes16=`c70668167e008bc65ec3909090909090`; insn bytes=`c70668167e00` @0x0047aa3c; `mov dword ptr [esi], 0x7e1668`; imm/operand detail below
    - op0: MEM base=esi index=none disp=0x0
    - op1: IMM 0x7e1668
- VA 0x0047a9e3: bytes16=`c70668167e00e8220400008bc65ec204`; insn bytes=`c70668167e00` @0x0047a9e3; `mov dword ptr [esi], 0x7e1668`; imm/operand detail below
    - op0: MEM base=esi index=none disp=0x0
    - op1: IMM 0x7e1668
- VA 0x0047aa30: bytes16=`568bf1e8e870fbffc6465400c7066816`; insn bytes=`56` @0x0047aa30; `push esi`; imm/operand detail below
    - op0: REG esi

### 4. 0x7e3a2c..0x7e3a4c 表窗口 8 个 dword 与 E8 目标交集

- 严格口径: .text 原始字节逐 0xE8 命中 81715 处；rel32 目标落在 .text 内且 单指令复核为 `call` 的有效点 68807 处；去重目标集合 7279 个。

#### 表窗口口径=literal-VA: 0x007e3a2c..0x007e3a4c

| idx | VA | dword | 落在 .text | 属于 E8 目标集合 | 交集 |
|---:|---:|---:|---|---|---|
| 0 | 0x007e3a2c | 0x00432610 | YES | NO | ∅ |
| 1 | 0x007e3a30 | 0x00401940 | YES | NO | ∅ |
| 2 | 0x007e3a34 | 0x00431e80 | YES | YES | 0x431e80 |
| 3 | 0x007e3a38 | 0x0065d150 | YES | YES | 0x65d150 |
| 4 | 0x007e3a3c | 0x0065d190 | YES | YES | 0x65d190 |
| 5 | 0x007e3a40 | 0x00431f10 | YES | YES | 0x431f10 |
| 6 | 0x007e3a44 | 0x00431f30 | YES | NO | ∅ |
| 7 | 0x007e3a48 | 0x00431f70 | YES | YES | 0x431f70 |

#### 表窗口口径=RVA→VA: 0x00be3a2c..0x00be3a4c

| idx | VA | dword | 落在 .text | 属于 E8 目标集合 | 交集 |
|---:|---:|---:|---|---|---|
| 0 | 0x00be3a2c | <no-raw-mapping> | - | - | - |
| 1 | 0x00be3a30 | <no-raw-mapping> | - | - | - |
| 2 | 0x00be3a34 | <no-raw-mapping> | - | - | - |
| 3 | 0x00be3a38 | <no-raw-mapping> | - | - | - |
| 4 | 0x00be3a3c | <no-raw-mapping> | - | - | - |
| 5 | 0x00be3a40 | <no-raw-mapping> | - | - | - |
| 6 | 0x00be3a44 | <no-raw-mapping> | - | - | - |
| 7 | 0x00be3a48 | <no-raw-mapping> | - | - | - |

### 5. 写 0x7e3a2c 站点的向前 0x100 字节目的寄存器溯源

NOT_FOUND: 全 .text 静态解码未发现 `mov [reg/mem],0x7e3a2c` 写站点；无可回溯目的寄存器。
### 6. 正反控（同一次取证输出）

- 正控 0x47aa3c: bytes=`c70668167e00`; `mov dword ptr [esi], 0x7e1668`; 写 0x7e1668=YES
- 反控错锚 0x47aa3d: bytes=`06`; `push es`; 不得解码为 c706 写=PASS
- 反控 ret 填充区: 连续 >=16B 的 0xC3 运行 0 段（最长 0B）；其中 0x7e3a2c 立即数写计数=0（预期 0，仅控制不采信）

### 7. 结论表

| 假设 | 状态 | 依据（聚合计数） |
|---|---|---|
| H1 双表写集合均存在 | 未支持 | 写 0x7e1668: literal=200 / RVA映射=200；写 0x7e3a2c: literal=0 / RVA映射=0 |
| H2 仅 0x7e1668 写，0x7e3a2c 仅数据 | 支持（静态口径） | 写 0x7e1668=400；0x7e3a2c 非写命中=0；0x7e1668 歧义=44（不阻止 H2）；0x7e3a2c 歧义=0 |
| H3 字节口径不足/寄存器间接不可判 | 保留 | 歧义命中=44；不可判溯源=NOT_FOUND |

- 仍缺证据（禁止升格）:
  - 本轮仅静态指令解码；是否为 vptr 替换、调用约定、类名/符号名均未判定，不得由数据等价升格。
  - 0x7e3a2c 表窗口若确为旧表型内容，其运行期使用者与写入链需另行授权动态取证；本轮不推断。
  - 反汇编歧义起点若存在，需人工/跨家族复核，不在此闭合。

- 取证脚本自身耗时: 8.75s
- 说明: 调度元数据（实际轮次/耗时/OVERTIME）由主会话回填；本报告所有取证数字均来自本次单脚本实测。
