# R293AA 静态本体取证证据

轮次：R293 压缩接力第 AA 段
工作目录：/home/t628/projects/ra2-campaign-forge
目标：回答游戏代码问题「全局 dim 0x89c2dc 的初值与写入来源是什么」

## 一、待回答问题与候选解释区分

问题：网格数组维度 dim（全局 0x89c2dc）的初值和写入来源。

候选解释：
- H1 编译期硬编码常量（仅一条立即数写入）
- H2 运行期参数（寄存器写入，源头可追到配置或地图尺寸）
- H3 多处写入共同维护的状态变量

区分观察：枚举所有对 0x89c2dc 的写指令及源操作数。
一条立即数写 → H1；寄存器写且源头可追 → H2；多处写 → H3。

实测结论：全 TSV 写指令唯一，`42ac60 a3dcc28900 mov dword ptr [0x89c2dc], eax`，
源 eax = dword[eax_param+0xc] + dword[eax_param+8] + 1，来自函数参数对象字段，
属运行期值 → **H3 排除、H1 排除、支持 H2**（值来自对象字段，字段语义为运行期尺寸结构；
字段名需 win-main 运行期确认，t628 静态不自称具体字段名）。

## 二、权威数据

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- _r281_lead/insn.tsv 1392706 行，四列格式：地址 TAB 字节hex TAB 助记符 TAB 操作数
- ImageBase 0x400000，.text 线性映射（VA - fileoff = 0x400000）
- check_disc.py（lead/next_re_20261117_r14/check_disc.py）现态 exit 1，唯一 FAIL C16b

## 三、dim 写入链字节实证

0x42ac00 函数入口；0x42ac52 mov eax,[esp+0xc] 取参数对象指针。

```
42ac52  8b44240c        mov eax, dword ptr [esp + 0xc]
42ac56  8b480c          mov ecx, dword ptr [eax + 0xc]
42ac59  8b5008          mov edx, dword ptr [eax + 8]
42ac5c  8d441101        lea eax, [ecx + edx + 1]
42ac60  a3dcc28900      mov dword ptr [0x89c2dc], eax
42ac65  0fafc0          imul eax, eax
42ac68  8d3c8500000000  lea edi, [eax*4]
42ac6f  57              push edi
42ac70  e8a2e13900      call 0x7c8e17
```

代数链：dim = [obj+0xc] + [obj+8] + 1；dim2 = dim*dim；edi = dim2*4 = 4*dim²。
[eax+8] 与 [eax+0xc] 成对出现，典型二维尺寸结构；静态不猜测字段名。

## 四、四处分配与返回指针去向

同一函数内 0x7c8e17 被直接调用 4 次（卡面背景误写为 2 次，实测订正）：

```
42ac6f  push edi / 42ac70  call 0x7c8e17 / 42ac76  mov [esi+0x1c], eax
42ac75  push edi / 42ac79  call 0x7c8e17 / 42ac7f  mov [esi+0x18], eax
42ac7e  push edi / 42ac82  call 0x7c8e17 / 42ac88  mov [esi+0x24], eax
42ac87  push edi / 42ac8b  call 0x7c8e17 / 42ac90  mov [esi+0x20], eax
```

0x42ac75 是 push edi 而非 call（卡 B 实测订正）。add esp,0x10 独立佐证四参数。
四个返回指针分别存 esi+0x1c/0x18/0x24/0x20；函数内无写循环、无 rep stosd、未存全局，
为四个同尺寸独立数组。

## 五、0x89c2dc 引用全量统计（主会话独立复算）

以 insn.tsv 为口径的初次复算：写 1、读 mov 63、读 imul 162、add 立即数 1。
**跨家族审计发现 TSV 在 VA 0x5a0fff 解码失步**（TSV 把该处错分为 `0f` / `af scasd` /
`05dcc28900 add eax,0x89c2dc` 三行伪指令，真实是一条
`0x5a0fff 0faf05dcc28900 imul eax, dword ptr [0x89c2dc]`）。
主会话用逐裸字节命中点归属解码法独立复算（audit_recalc.py，12 PASS/0 FAIL）确认地面真值：

- 写指令：1 条（0x42ac60）
- imul 读：163 条（含被 TSV 漏记的 0x5a0fff）
- mov 指令：64 条（1 写 + 63 读）
- add eax,0x89c2dc：**0 条**（TSV 幻影行，不存在）
- 裸字节 dc c2 89 00 全文件出现：227 次 = 227 条独立指令各贡献 1 次
  （1 写 + 63 mov 读 + 163 imul 读），无孤立命中、无一条指令贡献 2 次
- 所有 227 次命中全部落在 .text，数据段引用 0 次
- 全 TSV call 0x7c8e17：2832 条（文本匹配与 E8 rel32 小端字节解码一致）
- insn.tsv 共 138 行点开头伪指令，说明失步非孤例；凡以 TSV 为唯一证据的计数结论，
  建议补 chunked Capstone 地面真值扫描。0x5a0fff 处字节流
  `74230fbf4424160faf05dcc289000fbf4c241403` 经 Capstone 与 objdump 双解码一致。

## 六、与上一轮四处分配点对照

R293Z 的四处 0x7c8e17 分配点 0x578e8b/0x57a0f1/0x5856e3/0x585d32 尺寸链为
0x50×dim²（80 倍），本处 0x42ac70 为 4×dim²（4 倍），两者不一致。
第四处 0x585d32 审计补追溯到 0x585d0c mov edi,[0x89c2dc] + 0x585d16 imul edi,edi，
确认同为 80×dim²。本处四个数组为 4 字节元素，上轮四处为 0x50 字节槽结构网格，
属两套不同的分配体系，均共享同一个 dim 全局 0x89c2dc。

## 七、正反控自测

- 正控：0x42ac60 必须被识别为唯一写指令 → PASS
- 负控：0x89c2dd（地址加一）裸字节与 TSV 操作数均零命中 → PASS
- capstone 小区间 detail 精解 0x42ac42..0x42ac96（仅 84 字节，未整段展开，防 OOM）→ PASS
- 主会话 lead_recalc.py：19 PASS / 0 FAIL（其中 read_imul_162 与 raw_in_operand_226 依赖 TSV 口径，
  经审计订正后由 audit_recalc.py 的地面真值口径取代）
- 主会话 audit_recalc.py：12 PASS / 0 FAIL（逐命中归属解码，地面真值口径）

## 八、子代理交付与轮次

- 卡 A（任务 1236，hy4flash-free，申请 80 实跑 27 轮，无 OVERTIME）：
  _r293/r293aa/cardA/report.txt 与 summary.json
- 卡 B（任务 1237，hy4flash-free，申请 80 实跑 21 轮，无 OVERTIME）：
  _r293/r293aa/cardB/report.txt 与 summary.json
- 审计卡（任务 1238，deepseek，申请 50 实跑 24 轮，[OVERTIME 13.33' vs 8.0']）：
  _r293/r293aa/audit/audit_report.md（293 行）与 verdict.json（8 条）。
  裁决 6 CONFIRMED / 2 PARTIAL（D2/D3 为定性错误非取证未完成）；核心发现 TSV 在
  0x5a0fff 解码失步，主会话 audit_recalc.py 12 PASS/0 FAIL 独立复算确认。

## 九、未取得项（禁止 t628 静态自称）

- dim 运行期数值、[obj+8]/[obj+0xc] 的具体字段名 → 须 win-main 动态
- 四个 4×dim² 数组的运行期内容 → 须 win-main 动态
- 0x5671a5/0x6851a7 两个直接调用者的上层语义 → 可后续静态追，本轮未展开
