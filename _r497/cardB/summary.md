# S497-R497-B 取证摘要

## 1. 身份与锚点

- EXE `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`：sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`，size `4825360`，ImageBase `0x400000`。
- 节表：.text va=0x401000 vsize=0x3df38d raw=0x1000/0x3e0000; .rdata va=0x7e1000 vsize=0x30074 raw=0x3e1000/0x31000; .data va=0x812000 vsize=0x367be4 raw=0x412000/0x6c000; .rsrc va=0xb7a000 vsize=0x18128 raw=0x47e000/0x19000; .detour va=0xb93000 vsize=0x2718 raw=0x497000/0x3000。
- 0x4d19bd 字节 `ff 24 8d 34 23 4d 00`（应 `ff 24 8d 34 23 4d 00`，ok=True）；全 .text 精确匹配 1 处。
- 0x4d2334 五 dword：0x4d1c4a, 0x4d19c4, 0x4d2208, 0x4d1ad9, 0x4d2311；落在 .text 的五目标：['0x4d19c4', '0x4d1ad9', '0x4d1c4a', '0x4d2208', '0x4d2311']。
- 0x7e8bc0 七 dword：0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980；落在 .text 的七目标：['0x4d2980', '0x4d29b0', '0x4d2a10', '0x4d2b20', '0x4d2b50', '0x4d2ba0', '0x4d2d10']。
- 错误锚 +1/+2：字节匹配 0 处，表 dword 匹配 0 处；E8 入站 {"0x4d19be": 0, "0x4d19bf": 0, "0x4d2335": 0, "0x4d2336": 0, "0x7e8bc1": 0, "0x7e8bc2": 0, "0xdeadbeef": 0}（均须 0）。

## 2. 逐函数解码（入口至首 ret，上限 512 条）

target | entry16 | first_ret | body_len | insns | cap_reached | first3 | E8 calls | const_refs | decode_error
--- | --- | --- | ---: | ---: | --- | --- | --- | --- | ---
0x4d1c4a | `8b 43 6c c7 44 24 20 00 00 00 00 85 c0 0f 8e b4` | NONE | 1751 | 512 | YES | mov mov test | 0x6d2140,0x565730,0x45eca0,0x45ec90,0x6d1fe0,0x6d20e0,0x565730,0x483e30,0x4aed70,0x4aed70,0x4aed70,0x6d2140,0x565730,0x6d20e0,0x4aed70,0x565730,0x6d20e0,0x4aed70 | - | MAX_INSNS reached without ret
0x4d19c4 | `8d 53 34 8b 43 34 89 84 24 1c 01 00 00 8d 84 24` | NONE | 1742 | 512 | YES | lea mov mov | 0x565730,0x41c230,0x6d2140,0x47f6a0,0x47f510,0x565730,0x6d2140,0x6d20e0,0x483e30,0x4aed70,0x6d2140,0x565730,0x45eca0,0x45ec90,0x6d1fe0,0x6d20e0,0x565730,0x483e30,0x4aed70,0x4aed70,0x4aed70 | - | MAX_INSNS reached without ret
0x4d2208 | `a1 24 73 88 00 8b 6f 04 8b 17 8b 88 b0 00 00 00` | 0x4d2331 | 298 | 85 | no | mov mov mov | 0x565730,0x6d20e0,0x4aed70 | - | -
0x4d1ad9 | `8b 53 60 8d 73 34 8b ce 8b 02 8b 11 89 44 24 18` | NONE | 1726 | 512 | YES | mov lea mov | 0x565730,0x6d2140,0x6d20e0,0x483e30,0x4aed70,0x6d2140,0x565730,0x45eca0,0x45ec90,0x6d1fe0,0x6d20e0,0x565730,0x483e30,0x4aed70,0x4aed70,0x4aed70,0x6d2140,0x565730 | - | MAX_INSNS reached without ret
0x4d2311 | `8b 74 24 68 a1 c4 3c 8b 00 46 3b f0 89 74 24 68` | 0x4d2331 | 33 | 12 | no | mov mov inc | - | - | -
0x4d2d10 | `56 8b f1 8b 46 04 c7 06 c0 8b 7e 00 85 c0 74 17` | 0x4d2d56 | 73 | 24 | no | push mov mov | 0x7c8b3d,0x7c8b3d | 0x7e8bc0 | -
0x4d29b0 | `8b 44 24 04 53 55 56 8b 50 08 57 8b 79 08 3b fa` | 0x4d29f6 | 73 | 35 | no | mov push push | - | - | -
0x4d2a10 | `53 55 8b 6c 24 0c 33 db 56 3b eb 57 8b f1 0f 84` | 0x4d2a8f | 130 | 57 | no | push push mov | 0x7c8e17 | - | -
0x4d2b20 | `53 56 8b f1 33 db 8b 46 04 3b c3 74 11 38 5e 0d` | 0x4d2b46 | 39 | 18 | no | push push mov | 0x7c8b3d | - | -
0x4d2b50 | `8a 41 0c 53 55 56 84 c0 57 75 09 5f 5e 5d 33 c0` | 0x4d2b61 | 20 | 13 | no | mov push push | - | - | -
0x4d2ba0 | `8a 41 0c 84 c0 75 05 33 c0 c2 04 00 8b 44 24 04` | 0x4d2ba9 | 12 | 5 | no | mov test jne | - | - | -
0x4d2980 | `8b 54 24 08 8b 41 04 c1 e2 04 03 d0 8b 44 24 04` | 0x4d29a6 | 41 | 14 | no | mov mov shl | - | - | -
0x4d2db0 | `53 56 57 8b 7c 24 10 8b f1 33 db 3b fb 89 5e 04` | 0x4d2dfe | 81 | 34 | no | push push push | - | 0x7e8bc0 | -

## 3. 全 .text E8 入站（64KB 分块 disasm_lite + raw E8 交叉核验）

- lite 直接 call 总数 68247；raw E8 总数 81715；双算法逐目标一致=True。
target | lite_count | callers | raw_e8_count
--- | ---: | --- | ---:
0x4d1c4a | 0 | - | 0
0x4d19c4 | 0 | - | 0
0x4d2208 | 0 | - | 0
0x4d1ad9 | 0 | - | 0
0x4d2311 | 0 | - | 0
0x4d2d10 | 0 | - | 0
0x4d29b0 | 0 | - | 0
0x4d2a10 | 0 | - | 0
0x4d2b20 | 0 | - | 0
0x4d2b50 | 0 | - | 0
0x4d2ba0 | 0 | - | 0
0x4d2980 | 0 | - | 0
0x4d2db0 | 5 | 0x4d09e7,0x4d0c92,0x4d0f81,0x4d13f1,0x4d2547 | 5

正控 0x4d2db0 E8 入站=5；正控集合=[{"target": "0x410170", "count": 48}, {"target": "0x4101c0", "count": 44}, {"target": "0x410320", "count": 54}, {"target": "0x410380", "count": 42}, {"target": "0x565730", "count": 435}, {"target": "0x6d2790", "count": 58}]（≥5 非零，实测 6）。

## 4. 交集表

- 五目标 ∩ 七目标：EMPTY。
- 五目标 E8 出边 ∩ 七目标 E8 出边：[]。
- 五目标 E8 入站调用者 ∩ 七目标 E8 入站调用者：[]。
- 五目标常量引用：[]；七目标常量引用：['0x7e8bc0']；交集：[]。
- 五目标前 4 字节：['8b 43 6c c7', '8d 53 34 8b', 'a1 24 73 88', '8b 53 60 8d', '8b 74 24 68']；七目标前 4 字节：['56 8b f1 8b', '8b 44 24 04', '53 55 8b 6c', '53 56 8b f1', '8a 41 0c 53', '8a 41 0c 84', '8b 54 24 08']；共有：[]。
- 五目标 E8 入站为 0 的个数=5；七目标 E8 入站为 0 的个数=7。

- 五目标中 3/5（0x4d1c4a/0x4d19c4/0x4d1ad9）在 512 条指令上限内未遇到 ret：入口落在既有函数中间，具备 switch case 块特征，与 H2 的异族判定相容；但这也使这 3 个目标的独立函数边界无法由静态解码确认（H3 的局部残余）。

## 5. 判定与仍缺证据

- H1（同族：共享 E8 边/入站调用者/0x7e8b38,0x7e8b1c,0x7e8bc0,0x4d2db0 引用/相同前 4 字节）：False。
- H2（异族）：True。
- H3（静态不足，体太短）：False。
- verdict: `H2`。

- 仍缺证据：
  - 无运行期消息号→跳转表索引映射，无法确认五目标被哪条 FF /4 路径实际调用
  - E8 静态入站不等于运行期调用关系，间接调用（vtable/函数指针）不可由此排除
  - 首 ret 之前的代码只覆盖单条线性路径，尾块可能共享后续代码

## 自检

self-tests: 17/17 pass

- [PASS] jt_insn_bytes: ff 24 8d 34 23 4d 00
- [PASS] jt_pattern_unique_in_text: hits=1
- [PASS] jt5_targets_all_text: ['0x4d19c4', '0x4d1ad9', '0x4d1c4a', '0x4d2208', '0x4d2311']
- [PASS] vt7_targets_all_text: ['0x4d2980', '0x4d29b0', '0x4d2a10', '0x4d2b20', '0x4d2b50', '0x4d2ba0', '0x4d2d10']
- [PASS] jt5_targets_distinct: [5053514, 5052868, 5054984, 5053145, 5055249]
- [PASS] vt7_targets_distinct: [5057808, 5056944, 5057040, 5057312, 5057360, 5057440, 5056896]
- [PASS] jt5_x_vt7_empty: []
- [PASS] wrong_anchor_byte_zero: hits=0
- [PASS] wrong_anchor_dword_zero: {"0x4d2335": {"first7": ["0xc4004d1c", "0x8004d19", "0xd9004d22", "0x11004d1a", "0x4d23", "0x4040404", "0x4040404"], "jt5_equal_hits": 0, "vt7_equal_hits": 0}, "0x4d2336": {"first7": ["0x19c4004d", "0x2208004d", "0x1ad9004d", "0x2311004d", "0x400004d", "0x4040404", "0x4040404"], "jt5_equal_hits": 0, "vt7_equal_hits": 0}, "0x7e8bc1": {"first7": ["0xb0004d2d", "0x10004d29", "0x20004d2a", "0x50004d2b", "0xa0004d2b", "0x80004d2b", "0x4d29"], "jt5_equal_hits": 0, "vt7_equal_hits": 0}, "0x7e8bc2": {"first7": ["0x29b0004d", "0x2a10004d", "0x2b20004d", "0x2b50004d", "0x2ba0004d", "0x2980004d", "0x4d"], "jt5_equal_hits": 0, "vt7_equal_hits": 0}, "0xdeadbeef": {"first7": [null, null, null, null, null, null, null], "jt5_equal_hits": 0, "vt7_equal_hits": 0}}
- [PASS] helper_e8_inbound_positive: lite=5 raw=5
- [PASS] jt_slot0_dword_0x4d1c4a: 0x4d1c4a
- [PASS] vt_slot0_dword_0x4d2d10: 0x4d2d10
- [PASS] positive_controls_nonzero: [{"target": "0x410170", "count": 48}, {"target": "0x4101c0", "count": 44}, {"target": "0x410320", "count": 54}, {"target": "0x410380", "count": 42}, {"target": "0x565730", "count": 435}, {"target": "0x6d2790", "count": 58}]
- [PASS] wrong_anchor_e8_inbound_zero: {"0x4d19be": 0, "0x4d19bf": 0, "0x4d2335": 0, "0x4d2336": 0, "0x7e8bc1": 0, "0x7e8bc2": 0, "0xdeadbeef": 0}
- [PASS] lite_raw_e8_all_agree: lite_calls=68247 raw_e8=81715 targets=26
- [PASS] all_12_decoded_within_cap_or_documented_cap: no_ret_within_cap=['0x4d19c4', '0x4d1ad9', '0x4d1c4a'] (3/12 reached cap; mid-function switch case blocks may legitimately lack a ret)
- [PASS] helper_decoded: helper_len=81
