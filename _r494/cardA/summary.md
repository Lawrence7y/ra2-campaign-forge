# S494-R494-A · 无直接边安装器段与 0x7e8bc0 第二虚表静态取证
静态可复算取证：`gamemd.exe` 未启动、无动态注入；全 .text 用 64KiB 分块 `disasm_lite`，`detail=True` 仅用于 16 个单地址 prologue 解码。此摘要与 `evidence.json` 由 `forensic.py` 单次运行输出。
## Work item 1 — PE 身份和八个安装器锚点
字段 | 值
--- | ---
sha256 | `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
size | 4825360
imagebase | 0x400000
entry_rva | 0x3cd80f
节表 | VA | RVA | raw_ptr | raw_size | virt_size | characteristics
--- | --- | --- | --- | --- | --- | ---
.text | 0x401000 | 0x1000 | 0x1000 | 0x3e0000 | 0x3df38d | 0x60000020
.rdata | 0x7e1000 | 0x3e1000 | 0x3e1000 | 0x31000 | 0x30074 | 0x40000040
.data | 0x812000 | 0x412000 | 0x412000 | 0x6c000 | 0x367be4 | 0xc0000040
.rsrc | 0xb7a000 | 0x77a000 | 0x47e000 | 0x19000 | 0x18128 | 0x40000040
.detour | 0xb93000 | 0x793000 | 0x497000 | 0x3000 | 0x2718 | 0xc0000040

八个站点均核验通过（8/8）：0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c。负控 shift+1=0、shift+2=0、末字节01=0、deadbeef=0。
## Work item 2 — 三个无直接 E8 区间
区间 | 解码指令数 | E8→0x4d2db0 | FF /2 间接 call | FF /4 间接 jmp | 仅寄存器间接 | MOV 到三个 vtable 常量 | 0x4d2db0 小端 dword 字面引用
--- | ---: | ---: | ---: | ---: | ---: | ---: | ---:
0x4d0860..0x4d08b0 | 22 | 0 | 0 | 0 | 0 | 2 | 0
0x4d08b0..0x4d097f | 65 | 0 | 1 | 0 | 0 | 2 | 0
0x4d164f..0x4d2520 | 1164 | 0 | 10 | 1 | 0 | 3 | 0

结论：三个区间全部没有 E8→0x4d2db0、没有其 dword 小端字面引用，也没有对 0x7e8bc0/0x7e8b38/0x7e8b1c 的 MOV 写；所有间接 call/jmp 见 evidence.json（含 FF 后的 ModRM 字节与来源操作数），其目标均为内存/寄存器操作数，不能静态解析成函数地址。
## Work item 3 — 全 .text E8 扫描与正负控
- 分块=62、去重地址=1394329、直接 call 指令总数=68247。
- 0x4d2db0 的 E8 入站：5 个，0x4d09e7, 0x4d0c92, 0x4d0f81, 0x4d13f1, 0x4d2547；E8 字节核验 ok=5 bad=0。
- 0x7e8bc0 的 E8 入站：0 个，。错锚 +1=0、+2=0、deadbeef=0（必须 0）。
- 对 0x7e8bc0 的绝对 dword 引用：4 次，按节：{'.text': 4}。
- E8 正控：0x410170=48, 0x4101c0=44, 0x410320=54, 0x410380=42, 0x565730=435, 0x6d2790=58，6/6 非零（要求≥5）。
## Work item 4 — 0x7e8bc0 与两表 39 目标
- 两表重算：0x7e8b38 32 槽（0x7e8b38..0x7e8bb4）、0x7e8b1c 32 槽（0x7e8b1c..0x7e8b98）、共享 25、并集 39；两表相互错位 7 dword，该错位下逐位置相同槽 0（与 R492 cardC 一致）。
- 0x7e8bc0 槽范围 0x7e8bc0..0x7e8bfc，比 0x7e8b38 晚 34 dword、比 0x7e8b1c 晚 41 dword；两个 32 槽参考表的末槽均早于 0x7e8bc0，因此三表之间不存在可直接逐 dword 对齐的重叠片段，只能做目标值集合比对。
- 0x7e8bc0 连续 16 个 dword：0x4d2d10, 0x4d29b0, 0x4d2a10, 0x4d2b20, 0x4d2b50, 0x4d2ba0, 0x4d2980, 0x0, 0x0, 0x404e0000, 0xa2529d39, 0x3f91df46, 0x0, 0x0, 0x0, 0x5。
- 落入 39 目标并集：1 个（0x4d29b0）；并集落入 16 目标：1 个（0x4d29b0）。
- 逐 dword 分类（slot | 值 | 节 | 可执行 | E8 入站 | 同索引等于 0x7e8b38/0x7e8b1c | 在并集内 | 错位匹配）；0x7e8bc0 各目标的 E8 入站计数由同一全 .text 分块 lite 复算：
slot | value | section | exec | E8 in | =38[i] | =1c[i] | in39 | 38-range-overlap | 1c-range-overlap
--- | --- | --- | --- | ---: | --- | --- | --- | --- | ---
0x7e8bc0 | 0x4d2d10 | .text | True | 0 | False | False | False | False | False
0x7e8bc4 | 0x4d29b0 | .text | True | 0 | False | False | True | False | False
0x7e8bc8 | 0x4d2a10 | .text | True | 0 | False | False | False | False | False
0x7e8bcc | 0x4d2b20 | .text | True | 0 | False | False | False | False | False
0x7e8bd0 | 0x4d2b50 | .text | True | 0 | False | False | False | False | False
0x7e8bd4 | 0x4d2ba0 | .text | True | 0 | False | False | False | False | False
0x7e8bd8 | 0x4d2980 | .text | True | 0 | False | False | False | False | False
0x7e8bdc | 0x0 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8be0 | 0x0 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8be4 | 0x404e0000 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8be8 | 0xa2529d39 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8bec | 0x3f91df46 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8bf0 | 0x0 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8bf4 | 0x0 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8bf8 | 0x0 | UNMAPPED | False | 0 | False | False | False | False | False
0x7e8bfc | 0x5 | UNMAPPED | False | 0 | False | False | False | False | False
- 族判定：0x7e8bc0 的 16 槽中前 7 个为可执行 .text 地址、后 9 个为零/数据值；与两表 39 目标并集交集=1（唯一 0x4d29b0），且三表槽范围不重叠。静态可证明它不是两表同一指针数组的平移视图；因缺少运行期对象身份，不能硬断言是否属于同一 C++ 对象族的另一子对象 vtable。
## Work item 5 — 单地址 detail prologue 解码
- 16 个目标中可执行=7、非执行=9；前 16 字节开头模式计数：{'8b 44 24': 1, '55 8b ec': 0, '83 ec': 0, 'push-reg x2+': 2}。
- 逐目标 prologue：
  - 0x4d2d10: 56 8b f1 8b 46 04 c7 06 c0 8b 7e 00 85 c0 74 17 kinds=[]
  - 0x4d29b0: 8b 44 24 04 53 55 56 8b 50 08 57 8b 79 08 3b fa kinds=['8b 44 24']
  - 0x4d2a10: 53 55 8b 6c 24 0c 33 db 56 3b eb 57 8b f1 0f 84 kinds=['push-reg x2+']
  - 0x4d2b20: 53 56 8b f1 33 db 8b 46 04 3b c3 74 11 38 5e 0d kinds=['push-reg x2+']
  - 0x4d2b50: 8a 41 0c 53 55 56 84 c0 57 75 09 5f 5e 5d 33 c0 kinds=[]
  - 0x4d2ba0: 8a 41 0c 84 c0 75 05 33 c0 c2 04 00 8b 44 24 04 kinds=[]
  - 0x4d2980: 8b 54 24 08 8b 41 04 c1 e2 04 03 d0 8b 44 24 04 kinds=[]
  - 0x0: None kinds=[]
  - 0x0: None kinds=[]
  - 0x404e0000: None kinds=[]
  - 0xa2529d39: None kinds=[]
  - 0x3f91df46: None kinds=[]
  - 0x0: None kinds=[]
  - 0x0: None kinds=[]
  - 0x0: None kinds=[]
  - 0x5: None kinds=[]
- 这些字节 prologue 只是弱启发式，不作硬判据；非执行目标无有效代码 prologue。
## 判定与仍缺证据
- H1（静态可达）：True（逐段三区间：[False, False, True]）。区间 [0]/[1] 未检出 E8→0x4d2db0、其小端字面引用或对 0x7e8bc0 的直接写；区间 [6] 在 0x4d1855 直接写 `mov dword ptr [edi + 0x5c], 0x7e8bc0`，构成一条到第二 vtable 的静态构造路径边。
- H2（局部独占）：False（逐段三区间：[True, True, False]）。只有 [0]/[1] 满足局部独占；三者均无 E8/静态字面边到 0x4d2db0，但 [6] 除了 0x7e8b38/0x7e8b1c 安装器写，还在 0x4d1855 写了 0x7e8bc0。
- H3（静态不足）：True。运行期填充的跳转表/函数指针表/异常表，以及经寄存器传递的目标，静态字节无法排除。
- verdict: `H1_STATIC_REACHABLE`。
- 解释：H1 仅由区间 [6] 的 0x7e8bc0 直接写支撑；[0]/[1] 仍为 H2 型局部独占，三者共同的 H1 跨八站共享不成立。H3 残差仍在。
- 仍缺证据：
  - Static bytes cannot exclude runtime-filled jump/function-pointer/exception targets in .data.
  - No dynamic object identity or this-pointer provenance is available; vtable family membership is structural only.
  - Prologue byte patterns are weak heuristics, not CFG-derived function boundaries.

## 自检
self-tests: 18/18 pass
- [PASS] sha256_matches_R493: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- [PASS] size_matches_R493: 4825360
- [PASS] imagebase_is_0x400000: 0x400000
- [PASS] eight_baseline_sites_verified: 8/8
- [PASS] site_shift_plus1_zero: 0
- [PASS] site_shift_plus2_zero: 0
- [PASS] site_last_byte_01_zero: 0
- [PASS] site_deadbeef_zero: 0
- [PASS] three_segments_all_decoded: [22, 65, 1164]
- [PASS] positive_control_5plus_nonzero: 6/6
- [PASS] wrong_anchor_plus1_zero: 0
- [PASS] wrong_anchor_plus2_zero: 0
- [PASS] wrong_anchor_deadbeef_zero: 0
- [PASS] target_e8_opcode_check_ok: ok=5 bad=0
- [PASS] union39_reproduced: union=39 common=25 ref_shift=7 identical=0
- [PASS] c0_table_16_fully_classified: 16
- [PASS] prologue_detail_only_single_targets: 16
- [PASS] full_scan_nonempty: calls=68247 addrs=1394329
