# S433-R433-B F23/F35 缺底数分类与 V658 版本化静态治理（只读分析）

> 本文件是本任务唯一产物。未修改 FACT_INDEX.tsv、check_disc.py、门禁常量、R14_COMMON、LEAD_LOCK、LEDGER、STATUS_BOARD、BOARD_ARCHIVE 或四件套；未预估回填 coverage.tsv / function_atlas.tsv，未绕过 D7，未改 86.19% 原值。全部数字由单个 Python 脚本一次运行实测。

## 0. 占位字段（供主会话回填）

- 实际轮次：(待主会话回填)
- OVERTIME：(待主会话回填)
- elapsed_script_sec=33.75

## 1. 正反控与 FACT_INDEX 结构实测

```
=== [0] POSITIVE CONTROL / V657 FACT_INDEX structure ===
FACT_INDEX exists=True readable=True path=lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv
bytes=571709 lines=75 header=['fact_id', 'statement', 'grade', 'evidence_paths', 'limitations']
sha256=54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef
card_expect_sha_prefix=54ba09d8 match=True
column_distribution(data)={1: 11, 2: 1, 4: 1, 5: 61}
grade_distribution={'<MISALIGNED:evidence_paths-as-grade,len=5680>': 1, '<SHORT>': 12, '[已证]': 32, '[流程]': 25, '[静态推断]': 1, '未取得': 3}
irregular_line_count=13 (expected 13)
  L59 fields=2 missing_by_position=grade,evidence_paths,limitations field_prefix=F58 || "COM 类工厂注册面（本段全解，字节级）：gamemd.exe 用 77 张 TClassFactory<T> vtable + 78 个
  L60 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=⑪ **R267 组（音频子系统七槽分属 5 个生命周期单元）**.: 0x87e720 / 724 / 728 / 72c / 730 /
  L61 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=⑱ **R268 静态构造表（0x812000..0x815da4）**: 该区间是 CRT 静态构造函数表，n=**3945** dwor
  L62 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=⑲ **构造顺序（表索引 = 初始化顺序，1..26 逐项定性）**: idx1 0x403ce0（sqrt(2*pow(256,2)) =
  L63 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=⑳ **0x406de0 静态不可达（闭合 R267 遗留 (e)）**: 全文件 dword 0x00406de0 出现 **0** 次、
  L64 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=㉑ **0x7edf50 单槽虚表 + slot0 析构器（闭合 R267 遗留 (f) 的槽数部分）**: 0x7edf50 +0x00 
  L65 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=㉒ **0x87e89c = DirectSound COM 接口指针 + 虚槽集合收窄（订正 R267）**: 创建调用 0x40948e
  L66 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=㉓ **0x406b10 启动链与字符串实读**: call 0x409360 → 8×（mov ecx 实例 + call 0x40100
  L67 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=㉔ **0x7c8fb0 语义定向**: R264 只证「含 fyl2x」。本轮由调用形态约束：0x406920 压 0x7e1710(25
  L68 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=㉕ **.data 槽族普查基线（供下一轮选目标）**: 0x87e1a0..0x8b8000 绝对操作数普查（排除控制流指令、只计落 .d
  L69 fields=4 missing_by_position=limitations field_prefix=【R275 追加·虚表总体从字节重建 + COL 配对律 + 装表位移律（主会话自测 0 FAIL）】(1) **census 独立重建** || [已证] || lead/next_re_20261117_r14/R14_COMMON.md(§2.254第1-6条);  _r209/m220b.py; || "未取得：{0000010C-…} 接口名（本机 docs/RE_COORDINATION.md:1033 只闭了 0x7F7C80 = I
  L70 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=(g) **R267 新增**（音七槽簇）：(1) 槽整体 +0x1000 命中 39 条而非 0——0x87f7xx 是真实浮点数据区，f
  L71 fields=1 missing_by_position=statement,grade,evidence_paths,limitations field_prefix=R268 未取得：① 0x87e89c 的 DSOUND COM 具体接口类型（ordinal 无名）与其 Release 虚调用归属（0x
F23 rows (fid,line,grade,has_coverage_kw,has_atlas_kw,missing_base_flag) = [('F23', 24, '未取得', True, False, True)]
F35 rows (fid,line,grade,has_coverage_kw,has_atlas_kw,missing_base_flag) = [('F35', 36, '[流程]', True, True, True)]
NEGATIVE CONTROL: F23/F35 numeric values are WITHHELD by hard rule (base files absent).

=== [1] V657 pointer form and V658 dir (read-only) ===
PTR: | 版本目录 | R17_R131_FACTINDEX_V657 |
PTR: | 相对路径 | lead/next_re_20261117_r14/R17_R131_FACTINDEX_V657/FACT_INDEX.tsv |
PTR: | sha256 | 54ba09d84e44136f661a5d904a11ddd864629cd3302176f8bff8621babd0c1ef |
PTR: | 字节数 | 571709 |
PTR: | 行数 | 75（1 表头 + 62 数据行） |
pointer_claimed_lines=(75, 62) measured_lines=75 claimed_data_rows=62 measured_data_rows=74 discrepancy=YES
V658_dir_exists=True
  V658/FACT_INDEX.tsv bytes=572925 lines=75 sha256=55b3474984efeed914e915f39eda4a208a9e45e725b4ee7dfec04f9da5ef6dac (read-only, not adopted)
pointer still resolves V657 -> V658 bump NOT executed by this card.

=== [2] NEGATIVE CONTROL / missing base files ===
coverage.tsv|function_atlas.tsv exact-name hits across repo = 0 []
base_missing=True ; therefore F23 five-numbers and F35 denominator are NOT provided.

```

## 2. 主题抽样与三桶分类

```
=== [3] _r294.._r429 evidence sampling and theme classification ===
sampled_round_dirs=133
theme_round_coverage={'call_family': 67, 'gate_reforge': 68, 'heap_thunk': 26, 'missing_base': 19, 'rtti_col_td': 9, 'rw_graph': 22, 'stack_this': 49, 'vtable_slot': 35}
THEME call_family rounds=67 examples=[(294, 'EVIDENCE_R294.md', 5, '承接 R293CK/CL：0x5d89f0 是安装 vtable 0x7eed40 的基类 Vector 初始化器，含 shl eax,2 → push eax → call 0x7c8e17 分配分支；0x5d86d0'), (294, 'EVIDENCE_R294.md', 20, '- 原始 E8 rel32 扫描得到 0x5d89f0 的六个直接调用站点：0x5d5f62、0x5d6048、0x5d609b、0x5d617c、0x5d61cf、0x5d79f0。正控 0x5d609b/0x5d61'), (294, 'EVIDENCE_R294.md', 22, '- 0x5d89f0 关键字节：0x5d89f9 3bc2 cmp eax,edx；0x5d8a0e 7424 je 0x5d8a34；0x5d8a16 7409 je 0x5d8a21；0x5d8a21 c1e002 '), (294, 'EVIDENCE_R294.md', 26, '- 初始化器 0x5d86d0 关键字节：0x5d86eb c70640ed7e00 安装 base 0x7eed40；0x5d8700 c1e002、0x5d8703 50、0x5d8704 e80e071f00 ca'), (294, 'EVIDENCE_R294.md', 27, '- 基类对照站点 0x5d5b28 c705a0fdab0040ed7e00 在 0x5d5b3f e8f92f1f00 call 0x7c8b3d 之前写 base vptr，并在 0x5d5b47 写 Capacit'), (294, 'EVIDENCE_R294.md', 51, '- task 1372，hy4flash-free/exec，卡 r294_a_callgraph.md，申请 80 轮，实跑 11 轮 / 4.92 分，无 OVERTIME。输出 _r294/r294_cardA/c')]
THEME gate_reforge rounds=68 examples=[(294, 'EVIDENCE_R294.md', 29, '## 3 门禁与台账现态'), (294, 'EVIDENCE_R294.md', 31, '- check_disc.py 本次实跑 exit 1，2 FAIL：C16 两节 2.348/2.350 低于 floor，C16b unpinned sections 16 > 2。C11b 12 个 claims-'), (294, 'EVIDENCE_R294.md', 63, '复算汇总：主会话 lead_recalc 9 项主链 + followup 4 项 + caller 1 项；审计复算 10/11 PASS，唯一 A6a FAIL 为复算脚本正则把 \\d+ 用于两位十六进制 0x10.'), (296, 'EVIDENCE_R296.md', 28, '主会话按规则 D 亲自复算：S1/S3 全写集合与回路体 30 条指令直接枚举（ebx 写 0、esi 写 0）、P3 空隙 esi 写恰好 {0x7d338d,0x7d338e,0x7d3391} 且 ebx 写 0、'), (296, 'EVIDENCE_R296.md', 50, '## 5 门禁状态复测（次优先）'), (296, 'EVIDENCE_R296.md', 52, 'check_disc.py 连续两次运行均 rc=1、输出 3047 字节、输出 sha256 前缀 17d5318454f5af76、失败集合恰为 {C16,C16b}（C16 两段 section body 低于 f')]
THEME heap_thunk rounds=26 examples=[(297, 'EVIDENCE_R297.md', 8, 'Question B: do globals 0xB78B94, 0xB78B98 and 0xB78B9C belong to one creation/cleanup/free lifecycle body?'), (297, 'EVIDENCE_R297.md', 30, 'Raw LE32 hit census over .text: 0xB78B94 has 16, 0xB78B98 has 13, 0xB78B9C has 17; negative control 0xB78B9D h'), (298, 'EVIDENCE_R298.md', 20, '- 分支订正：分配路径进入条件是 arg1 非零且 arg2 为零；arg1 为零时 0x5d86f1 直接跳到 0x5d8713，不调用分配器。cardA/cardB 的「when zero」措辞不精确，审计 #141'), (298, 'EVIDENCE_R298FN2.md', 5, 'Q1: What is the direct callee at 0x7ca090 reached from allocator-side writer 0x7cf7e8 at 0x7cfad6, and is it a'), (298, 'EVIDENCE_R298FN2.md', 21, 'Pattern counts: 4 rep movsd sites, 12 esi or edi operand uses in the selected pattern census, 1 direct E8 call'), (299, 'EVIDENCE_R299FN.md', 7, 'Q2: Helpers 0x7cbec1, 0x7cbeca and 0x7cbed3 are called from 0x7cbe1c. Are they cursor family internals, generi')]
THEME missing_base rounds=19 examples=[(294, 'EVIDENCE_R294.md', 21, '- 六站点均连续 push 同一零寄存器两次作为 cdecl arg[REDACTED] 与 arg[REDACTED]：前五站点分别由 [REDACTED] xor ebx,ebx、[REDACTED] xor edi,edi、[REDACTED] xor edi,'), (294, 'EVIDENCE_R294.md', 32, '- FACT_INDEX 最新目录 R[REDACTED]_R[REDACTED]_FACTINDEX_V[REDACTED] 中 F[REDACTED] 行仍声明 coverage.tsv 已失、五数与分母不可重数；本轮不裁定 grade、不预估回填，[REDACTED]% 原值维持。'), (296, 'EVIDENCE_R296.md', 22, 'result.txt 链摘要：A=[REDACTED]，B=[REDACTED]'), (309, 'EVIDENCE_R309.md', 23, '- [REDACTED] file offset [REDACTED] bytes ff[REDACTED]'), (310, 'EVIDENCE_R310.md', 56, '- [REDACTED] off [REDACTED]: bf[REDACTED]'), (311, 'EVIDENCE_R311.md', 39, '- [REDACTED] off [REDACTED]: ff[REDACTED]')]
THEME rtti_col_td rounds=9 examples=[(294, 'EVIDENCE_R294.md', 47, 'Q2：五个 push 串是否分别对应五个不同的派生 vtable RTTI 名？H1 = 五个串各自唯一关联一个派生 vtable 名且派生 vt 两两不同；H2 = 存在错配或重复。区分观察 = pefile 读 .d'), (294, 'EVIDENCE_R294.md', 52, '- task 1373，hy4flash-free/exec，卡 r294_b_rtti_strings.md，申请 80 轮，实跑 15 轮 / 2.0 分，无 OVERTIME。输出 _r294/r294_cardB'), (294, 'EVIDENCE_R294.md', 61, 'Q2：五个 .data C 串：0x830bcc Cooperative、0x830bd8 FreeForAll、0x830be4 Unholy、0x830bec Siege、0x830bf4 ManBattle；均在 '), (296, 'EVIDENCE_R296Q.md', 1, '# R296Q evidence: 0x7e5bc4 vptr installation bodies and 0x7e5c24 RTTI identity'), (296, 'EVIDENCE_R296Q.md', 9, 'Discriminating observation: if the 13 stores span many bodies with mixed this-register handling and mixed dest'), (296, 'EVIDENCE_R296Q.md', 23, 'Bounded PE reads confirm both canonical RTTI chains: COL signature dword0 is zero and dword3 at plus 12 equals')]
THEME rw_graph rounds=22 examples=[(294, 'EVIDENCE_R294.md', 8, 'Q2：全局容器 0xabfda0 的派生站点 0x5d7d08 是否在调用 0x5d86d0 前写入 vptr 和 Capacity/Count/IsAllocated 字段，构成 constructor-like re'), (294, 'EVIDENCE_R294.md', 25, '- 0x5d7ce0..0x5d7e49 函数体 89 条、单 ret 0x5d7e49。对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的引用只有两条：0x5d7d03 b9a0fdab00'), (294, 'EVIDENCE_R294.md', 27, '- 基类对照站点 0x5d5b28 c705a0fdab0040ed7e00 在 0x5d5b3f e8f92f1f00 call 0x7c8b3d 之前写 base vptr，并在 0x5d5b47 写 Capacit'), (295, 'EVIDENCE_R295.md', 27, '5. `0x59e2f2 8b4838` = `mov ecx,[eax+0x38]`，eax 来自 `0x59e2b7 call 0x578290`，窗口内无 eax 写入；随后 `0x59e2f5 cmp ecx,e'), (297, 'EVIDENCE_R297.prev.md', 5, 'R296 留下一个 ABI 依赖：S3 回路 0x7d3394-0x7d33e9 内 0x7d06e8 的 call eax 取自全局槽 0xb782c8，静态不可解析，结论依赖该回调保持 ebx。'), (299, 'EVIDENCE_R299_STATIC.md', 5, '问题一：R298 已证 0x7c93e8 释放体依赖全局 0xb78b94/0xb78b98/0xb78b9c，这些全局是否构成一个有字节级布局证据的堆描述符表？判据是初始化体与消费体能否给出一致的 0x14 步长、字段')]
THEME stack_this rounds=49 examples=[(294, 'EVIDENCE_R294.md', 8, 'Q2：全局容器 0xabfda0 的派生站点 0x5d7d08 是否在调用 0x5d86d0 前写入 vptr 和 Capacity/Count/IsAllocated 字段，构成 constructor-like re'), (294, 'EVIDENCE_R294.md', 25, '- 0x5d7ce0..0x5d7e49 函数体 89 条、单 ret 0x5d7e49。对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的引用只有两条：0x5d7d03 b9a0fdab00'), (295, 'EVIDENCE_R295.md', 10, '- Q2 候选解释 A：0x59e2ea 的缩放索引 +0x38 与 0x59e2f2 的标量 +0x38 是同族对象布局；候选解释 B：一个是有缩放步长的网格数组读取，另一个是整数哨兵/ID 槽。区分性观察：第二步是否'), (295, 'EVIDENCE_R295.md', 15, '2. `0x556520..0x556541` 共 18 条指令：0x556521 `mov esi,ecx`；0x556523 `c706a4d07e00` = `mov [esi],0x7ed0a4`；0x55652'), (295, 'EVIDENCE_R295.md', 16, '3. 薄壳 0x490400：0x490402 `mov esi,ecx`；0x490404 `c70658537e00` = `mov [esi],0x7e5358`；0x49040a `call 0x490490`。'), (295, 'EVIDENCE_R295.md', 23, '1. `0x5f1960..0x5f19af` 模式：0x5f1966 `8b4e38` = `mov ecx,[esi+0x38]`；0x5f196d `8b01` = `mov eax,[ecx]`（取 vtable')]
THEME vtable_slot rounds=35 examples=[(294, 'EVIDENCE_R294.md', 5, '承接 R293CK/CL：0x5d89f0 是安装 vtable 0x7eed40 的基类 Vector 初始化器，含 shl eax,2 → push eax → call 0x7c8e17 分配分支；0x5d86d0'), (294, 'EVIDENCE_R294.md', 8, 'Q2：全局容器 0xabfda0 的派生站点 0x5d7d08 是否在调用 0x5d86d0 前写入 vptr 和 Capacity/Count/IsAllocated 字段，构成 constructor-like re'), (294, 'EVIDENCE_R294.md', 25, '- 0x5d7ce0..0x5d7e49 函数体 89 条、单 ret 0x5d7e49。对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 的引用只有两条：0x5d7d03 b9a0fdab00'), (294, 'EVIDENCE_R294.md', 27, '- 基类对照站点 0x5d5b28 c705a0fdab0040ed7e00 在 0x5d5b3f e8f92f1f00 call 0x7c8b3d 之前写 base vptr，并在 0x5d5b47 写 Capacit'), (294, 'EVIDENCE_R294.md', 43, '承接 R293DD：六处派生 vptr 立即数均写在同一 ret 括号的栈槽上，每处后面是 push 标签串 + call 0x7b4630。'), (294, 'EVIDENCE_R294.md', 47, 'Q2：五个 push 串是否分别对应五个不同的派生 vtable RTTI 名？H1 = 五个串各自唯一关联一个派生 vtable 名且派生 vt 两两不同；H2 = 存在错配或重复。区分观察 = pefile 读 .d')]
FACT-candidate sampled lines: [(294, 'EVIDENCE_R294.md', 32, '- FACT_INDEX 最新目录 R[REDACTED]_R[REDACTED]_FACTINDEX_V[REDACTED] 中 F[REDACTED] 行仍声明 coverage.tsv 已失、五数与分母不可重数；本轮不裁定 grade、不预估回填，[REDACTED]% 原值维持。'), (294, 'EVIDENCE_R294.md', 63, '复算汇总：主会话 lead_recalc 9 项主链 + followup 4 项 + caller 1 项；审计复算 10/11 PASS，唯一 A6a FAIL 为复算脚本正则把 \\d+ 用于两位十六进制 0x10.'), (324, 'EVIDENCE_R324.md', 40, 'Static byte-level evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference,'), (325, 'EVIDENCE_R325.md', 29, 'Static byte-level evidence only. No gamemd.exe launch, no whole-text detail disassembly, no dynamic inference,'), (328, 'EVIDENCE_R328.md', 37, 'Static byte-level and decoded-dataflow evidence only. No gamemd.exe launch, no whole-text detail disassembly, '), (329, 'EVIDENCE_R329.md', 36, 'Static byte-level and decoded-dataflow evidence only. No gamemd.exe launch, no whole-text detail disassembly, '), (339, 'EVIDENCE_R339.md', 49, '未决：0x7cd868 是否为真正的全局初始化入口（零静态引用）；有无计算间接调用抵达 0x7cfbdf；reset/dec2 的间接调用途径；0xc4 位图与 0x44 位图是否构成每页 64 位两半及 0x204 页')]

=== [4] THREE-BUCKET CLASSIFICATION (concrete fid/line each) ===
BUCKET_VERSIONABLE (fid, FACT_INDEX line, grade): [('F01', 2, '[已证]'), ('F02', 3, '[已证]'), ('F03', 4, '[已证]'), ('F04', 5, '[已证]'), ('F05', 6, '[已证]'), ('F06', 7, '[已证]')]
  supporting _r line numbers: [(294, 'EVIDENCE_R294.md', 5), (294, 'EVIDENCE_R294.md', 8), (294, 'EVIDENCE_R294.md', 47), (294, 'EVIDENCE_R294.md', 52)]
BUCKET_MISSING_BASE (fid, FACT_INDEX line, grade, flags): [('F23', 24, '未取得', True, False, True), ('F35', 36, '[流程]', True, True, True)]
  supporting _r line numbers: [(294, 'EVIDENCE_R294.md', 21), (294, 'EVIDENCE_R294.md', 32), (296, 'EVIDENCE_R296.md', 22)]
BUCKET_MANUAL_ARBITRATION (FACT_INDEX line, field count): [(59, 2), (60, 1), (61, 1), (62, 1), (63, 1), (64, 1)]
  all irregular line numbers: [59, 60, 61, 62, 63, 64, 65, 66, 67, 68, 69, 70, 71]
VERDICT=H3 MIXED (versionable>=2=True missing>=2=True manual>=2=True irregular==13=True)

=== [5] PLACEHOLDERS FOR LEAD ===
实际轮次：(待主会话回填)
OVERTIME：(待主会话回填)
elapsed_script_sec=33.75
```

## 3. 结论

- 判定：**H3 MIXED**。可独立版本化条目存在（证据为 EXE 字节/反汇编/门禁 exit 自洽），缺底数条目（fid F23/F35）维持不可回填，13 行格式不齐可作为独立结构治理项处理。
- 反控成立：coverage.tsv / function_atlas.tsv 精确命中 0，本文不提供任何 F23/F35 数值。
- V658 目录虽已在盘中，但当前指针仍为 V657；本卡不执行 bump，仅给出可版本化/缺底数/人工裁定清单供主会话复算。
