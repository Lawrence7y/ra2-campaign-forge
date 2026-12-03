# R293DD 静态本体证据 — 六个 Initializer 派生 vptr 静态写站点与 class-specific callee 边界

## 0 本轮问题与区分判据

承接 R293DC 的 R1 遗留：七个 slot0 构造体全部写基类 vptr 0x7eee74，六个派生 vptr（0x7eee80/8c/98/a4/b0/bc）的安装点不在 12 体内。

Q1：六个派生 vptr 是否在静态指令流中存在可字节核验的写入指令？H1 要求至少一个派生 vt 有静态 store；H2 要求六个派生 vt 全无 store 立即数命中。区分观察 = insn.tsv 全语料 exact-immediate 扫描 + PE 字节比对 + 存储形态分类。

Q2：六个 slot1 类特异 callee 是否负责写派生 vptr？H1 要求某个 callee 体内含派生 vt 立即数 store；H2 要求六个 callee 体内全部为 0 命中。区分观察 = entry 到首个 ret 的升序函数体 + 内部立即数/存储/调用枚举。

## 1 子代理交付

- task 1368，hy4flash-free/exec，卡 r293dd_a_vptr_write_sites.md，申请 80 轮，实跑 5 轮 / 4.2 分，无 OVERTIME。产物 _r293/r293dd_cardA/cardA.py（129 行输出）。结论 H1：六个派生 vptr 各恰好 1 处 store，地址分别为 0x5d7e1c、0x5d7df0、0x5d7dc4、0x5d7d98、0x5d7d6c、0x5d7d45，全部落在单一 ret 括号 (0x5d7cd6,0x5d7e49] 内。
- task 1369，hy4flash-free/exec，卡 r293dd_b_callee_vptr.md，申请 80 轮，实跑 28 轮 / 3.17 分，无 OVERTIME。产物 _r293/r293dd_cardB/cardB.py（371 行输出）。结论 H2：六个 callee entry 至首个 ret 内派生 vptr 立即数命中 0，多为对 [esi] 写其他 vtable（如 0x7ee424），MPCooperative 另写 15 个 distinct 字段。
- task 1370，deepseek/audit，卡 r293dd_d_audit.md，50 轮上限，实跑 17 轮 / 8.6 分，**[OVERTIME]**（8.6' vs 预算 8.0'）；A1–A6 全 PASS，附带提出两处需主会话复算的措辞/语义边界：MPCooperative 0x5c1470 无字面首 ret（经 tail jmp 0x5c15db→0x5c15df 后续才到 0x5c163c）；栈上 [esp+off] store 不构成运行期对象 vptr 安装证据。

## 2 主会话独立复算

脚本 _r293/r293dd/lead_recalc.py 与 _r293/r293dd/audit_recalc 段，主复算 **63/63 PASS**，补复算 A3/A6/MPCooperative 边界 **10/10 PASS**，共 **73/73 PASS**，0 FAIL。

语料：_r281_lead/insn.tsv sha256 前缀 3677ef4c1fca8792，1392706 行；gamemd.exe sha256 前缀 73201cc021497c95。注意 TSV 四列顺序为 address、bytes、mnemonic、operand（复算脚本曾因误把 mnemonic/bytes 对调产生 12 条假 FAIL，已修正后全绿，此错仅为脚本解析，不影响子代理证据）。

### Q1 六个派生 vptr 的静态写站点（H1 成立）

| 类 | vt | 写站点 | 指令字节 | 指令 | 后续 |
|---|---|---|---|---|---|
| MultiplayerBattle | 0x7eeebc | 0x5d7d45 | c7442410bcee7e00 | mov [esp+0x10], 0x7eeebc | call 0x7b4630 |
| MultiplayerManBattle | 0x7eeeb0 | 0x5d7d6c | c7442410b0ee7e00 | mov [esp+0x10], 0x7eeeb0 | push 0x830bf4; call 0x7b4630 |
| MultiplayerSiege | 0x7eeea4 | 0x5d7d98 | c7442414a4ee7e00 | mov [esp+0x14], 0x7eeea4 | push 0x830bec; call 0x7b4630 |
| UnholyAlliance | 0x7eee98 | 0x5d7dc4 | c744241898ee7e00 | mov [esp+0x18], 0x7eee98 | push 0x830be4; call 0x7b4630 |
| FreeForAll | 0x7eee8c | 0x5d7df0 | c744241c8cee7e00 | mov [esp+0x1c], 0x7eee8c | push 0x830bd8; call 0x7b4630 |
| MPCooperative | 0x7eee80 | 0x5d7e1c | c744242080ee7e00 | mov [esp+0x20], 0x7eee80 | push 0x830bcc; call 0x7b4630 |

全语料 exact-immediate：六个派生 vt 各 1 命中，且都是 store；基类 0x7eee74 共 9 命中（0x5d7582、0x5d7cd0、0x5d7fd9、0x5d7ff9、0x5d8019、0x5d8039、0x5d8059、0x5d8079、0x5d8099），正控满足 ≥7；负控 0x7eee70、0x7eeec0 命中均 0。六处 PE 原始字节与 TSV bytes 列逐字节相等。ret 括号独立复算：(0x5d7cd6,0x5d7e49] 内唯一 ret 为 0x5d7e49，上一 ret 在 0x5d7cd6，入口 0x5d7ce0 为 sub esp,0x1c，六处 store 全部在内 —— 单函数边界可信。

### Q2 六个 slot1 callee 体内无派生 vptr store（H2 成立）

六个入口 0x5c5ce0、0x5c1470、0x5c0dd0、0x5c6150、0x5ca630、0x5cb3a0 的 PE 前 4 字节均为 8b442418，slot1 体内直接 call 命中六个 callee。各体 entry→首个 ret 内对七个 vtable 立即数的命中全为 0；写的是其他 vptr 或配置字段：FreeForAll [esi]=0x7ee424、MultiplayerBattle [esi]=0x7ee184、ManBattle [esi]=0x7ee50c、Siege [esi]=0x7ee6fc、UnholyAlliance [esi]=0x7ee814，各 1 处；MPCooperative 共 15 个 distinct store destination，含 [esi]=0x7ee370/0x7e4e78/0x7ee350、[edi] 系列与 [esi+0x10]/[esi+0x14] 等。

审计提出的措辞瑕疵已复算：0x5c1470 首条 ret 为 0x5c163c，中途经 0x5c15db tail jmp 0x5c15df；无论取 tail-jmp 后续段还是首条真实 ret，派生 vt 命中都为 0，H2 不受影响。

### 语义边界（不得越界）

审计 A5 与复算一致：mov [esp+off],imm 是静态栈槽 store，**不是**运行期对象 vptr 已安装的证据。随后 lea edx,[esp+off]、lea ecx,[esp+8]、call 0x7b4630 提示栈上临时结构，但对象身份/allocator 返回/运行期 vptr 值仍留 win-main，不在本静态轮断言。两执行卡均显式打印 static_only / no_runtime_inference，无越界语句。

## 3 门禁与台账

F01 追加 R293DD 组：六个派生 vt 静态 store 地址/字节 + 六个 callee 零命中 + 语义边界。走 V656 → V657 版本目录 + 指针 + 门禁重钉流程；C19/C20 回归。F23/F35 不裁定、不回填；86.19% 原值维持。C16/C16b 本轮实跑 exit 1、2 FAIL（C16 节 348/350 低 2/12 字节；C16b unpinned 20 节，因新增 2.435 从 19 递增），C19/C20 绿；本轮不尝试门禁收口。

## 4 边界与纪律

未启动游戏；全语料仅文本行扫描，PE 仅小窗口字节核验；未对整段 .text 开 detail=True；无后台取证孤儿。运行期 vptr 落点、callee 动态对象身份与 allocator 返回地址留 win-main；禁投项与元审计红线不变。
