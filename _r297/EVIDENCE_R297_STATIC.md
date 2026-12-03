# R297 静态本体证据 — 0x7c8d20 函数语义与 0x7c8e17/0x7c8b3d 分配释放配对

## 0 开局问题与判据

承接 R296 未取得项：0x7c8e25 的两个静态调用者 0x4015d2/0x734e93 均 push 固定第五参 0x7c8d20，但其语义不明；0x7c8e17 分配器与 0x7c8b3d 释放器是否配对亦未闭环。

本轮两问与区分观察：

1. 0x7c8d20 是可调用的真实函数，还是伪装成函数入口的常量/错位薄壳？判据是 ret 界内字节、帧建立、实参槽读取、大小写折叠/函数调用结构与全程序引用形态。
2. 0x7c8e17 与 0x7c8b3d 是同一容器字段的分配/释放配对接口，还是互不相关的通用工具？判据是各自函数体、字段槽 [esi+4]、字节标志 [esi+0xd] 门控以及 setter 内的共现与实参形态。

本轮只做静态字节与 TSV 复算，未启动 gamemd.exe，未采信任何运行期对象身份。

## 1 主会话独立复算（先于子代理交付完成）

脚本 `_r297/lead/lead_recompute.py` 与 `_r297/lead/followup_recompute.py` 均为一次性流式扫描 TSV（139 万行级），仅对 cited 地址逐条 PE 回读；无整段 detail，无游戏启动。输出见 `lead_recompute.txt`、`followup_recompute.txt`。

输入 sha256：

- `ra2bench/gamemd.exe` = `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- `_r281_lead/insn.tsv` = `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`
- `out/reverse/symbols.json` = `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`

### 1.1 0x7c8d20 是大小写不敏感字符串比较类函数（H1 成立）

- 入口字节 `55 8bec`（push ebp; mov ebp,esp），ret 界内 85 条指令，唯一 ret 在 `0x7c8def`（`c3`）；前 6 字节与 TSV 完全一致。
- 帧内读 `[ebp+8]` 到 esi、`[ebp+0xc]` 到 edi，作为两个字节串指针逐字节推进（`8a06`/`46`/`8a27`/`47` 与 `8a1f` 等）。
- ASCII 折叠核心：`2c41` sub al,0x41；`3c1a` cmp al,0x1a；`1ac9` sbb cl,cl；`80e120` and cl,0x20；`02c1` add al,cl；`0441` add al,0x41；对 ah/bl 重复同构逻辑。
- 非 ASCII 路径调用 `0x7cb063` 两次（0x7c8db4、0x7c8dbe），错误/锁路径调用 `0x7cd9f5`（0x7c8d90）与 `0x7cda56`（0x7c8de1）；全局 `0xb78298` flag 决定快/慢路径，慢路径有 lock inc/dec 计数 `0xb78ba4`。
- 返回值经 `movsx eax,al` 或 `sbb` 序列产生有符号比较结果，随后 `pop ebx/esi/edi; leave; ret`。这是一条完整、可调用的 stricmp/CompareString 风格函数体，不是数据或错位薄壳。
- 全 TSV 直接 E8 调用 0x7c8d20 共 527 处；含字面 0x7c8d20 的操作数 531 条（527 call + 4 push，push 站点 0x4013b1/0x4015c3/0x7348d2/0x734e89），零 jmp；PE 中 4 字节 LE `20 8d 7c 00` 映射出四个 VA：`0x4013b2`、`0x4015c4`、`0x7348d3`、`0x734e8a`。主会话初版脚本因 VA 映射条件写作 `v <= i-ptr` 误报两个（只保留后两处），规则 D 复算脚本与审计二Pass 均实测四处，以四处为准。
- `0x4015d2` 与 `0x734e93` 本身都是 `call 0x7c8e25`，前面紧邻 `push 0x7c8d20`（`0x4015c3`、`0x734e89`）。因此 0x7c8d20 是传给 0x7c8e25 的比较回调地址，不是 0x7c8e25 的调用者。
- 正负控：A 入口 `558bec` PASS；`0x7c8d21` 是合法反汇编行但不是函数入口且零调用者，负控 PASS；cited 150 地址 PE 回读 0 失配。

### 1.2 0x7c8e17 / 0x7c8b3d 是同一容器字段的分配/释放配对（H1 成立）

- `0x7c8b3d` 仅 4 条：`ff742404 push [esp+4]`；`e8a2080000 call 0x7c93e8`；`59 pop ecx`；`c3 ret`。单参数、调用方清理的 free stub。
- `0x7c8e17` 是 6 条薄壳：`6a01 push 1`；`ff742408 push [esp+8]`；`e820060000 call 0x7c9442`；两次 `59 pop ecx`；`c3 ret`。
- `0x7c8e25` 函数体 50 条（至首个 ret 0x7c8e92），两条 `ff5518 call dword ptr [ebp+0x18]` 在 0x7c8e62 与 0x7c8ea1；第一处前 `push dword [ebp+8]` 与 `push esi`（分配目标长度/起始），第二处前 `push dword [ebp+0xc]` 与 `push dword [ebp+8]`。第五栈参 [ebp+0x18] 是可变比较/操作回调；两个静态调用者传固定 0x7c8d20，但不宜外推为全局唯一回调。
- 派生 setter `0x5d8730`：`lea eax,[ebp*4]`@0x5d874a → `push eax`@0x5d8751 → `call 0x7c8e17`@0x5d8752；分配返回写 `[esi+4]`。释放路径 `mov eax,[esi+4]`@0x5d8795 → `push eax`@0x5d8798 → `call 0x7c8b3d`@0x5d8799 → `mov [esi+4],0`@0x5d87a1，由 byte `[esi+0xd]` 门控。
- 基类 setter `0x5d8590` 完全镜像：`call 0x7c8e17`@0x5d85b6；`call 0x7c8b3d`@0x5d8606；同一字段与标志。
- 析构 `0x5c5990` 24 条至 `c20400 ret 4`@0x5c59d6：`mov eax,[esi+4]`@0x5c5993 → `call 0x7c8b3d`@0x5c59a8 → `mov [esi+4],0`@0x5c59b0；另有第二释放 `call 0x7c8b3d`@0x5c59cb。
- 直接调用者计数：0x7c8e17 = 2832，0x7c8b3d = 4498，0x7c8d20 = 527；三组直接调用者地址集合两两交集为 0。这并不否证配对——分配在 setter 内，释放在 setter 内或析构内，直接的 E8 落点不同函数；字段级共现才是判据。
- 正负控：0x7c8e17 首字节 `6a01` PASS；0x7c8b3d 是 TSV 函数入口且有 4498 直接调用者 PASS；`0x4015c3`/`0x734e89` 两个 push 位点命中 PASS；fake `0x7c8b3e` 零直接调用者 PASS；followup 193 cited 地址 PE 回读 0 失配。

### 1.3 排除与保留

- 已排除：0x7c8d20 为 0x7c8e25 第五参的常量编码或数据伪入口（85 条真实函数体、帧与回调参数消费否定该说）。
- 已排除：0x7c9442 是 0x7c8e25 调用桥（R296 已订正，本轮未改）。
- 仍缺：0x7c8e25 两个间接调用在 0x4015d2/0x734e93 之外的 2829 个薄壳调用点各自传入什么回调；运行期对象身份、具体分配大小与返回值；以上留 win-main 动态项或后续静态逐调用者窗口分类，不在本轮外推。

## 2 审计与子代理交付复核

- free 执行卡 #1501（39 轮/412 秒，无 OVERTIME）交付 `BODY_VERDICT: REAL_FUNCTION`，85 指令 / 208 字节、527 E8 调用、531 字面行、4 push、4 处 raw LE，与主会话复算一致。
- free 执行卡 #1502（35 轮/340 秒，无 OVERTIME）交付 `PAIR_VERDICT: INDEPENDENT_UTILITIES`，依据是调用者集合零交集与 CRT 风格通用函数体；主会话规则 D 复算确认其数字，并订正其解释：通用工具仍可在调用方构成字段级配对接口，两个结论并不矛盾。
- deepseek 只读审计 #1503 输出审计脚本与两轮输出；规则 D 主会话脚本 `_r297/lead/audit_recompute.py` 10/10 PASS，457 cited 地址 PE 零失配，正负控全过。审计二 Pass 独立发现 4 处 raw LE dword，主会话据此订正初版漏报两处。
- 审计卡要求 AUDIT.md 最终结论行；若其最终轮次带 OVERTIME 或未写 AUDIT.md，以本规则 D 复算为准，不采信未复算结论。

## 2.1 审计回收后续订（compact 后回收 #1503）

deepseek 审计 #1503 最终 16 轮 / 590 秒（9.83 分，带 OVERTIME）交付 `_r297/audit/AUDIT.md`（sha256 f9a8e99e6519c7ce），`AUDIT_FINAL: PARTIAL`：V3 REFUTED（4 处而非 2 处 raw LE dword，已在本文件 1.1 订正）、V6 push 顺序细节更正（0x7c8e5e 为 push esi，0x7c8e5f 为 push [ebp+8]，本文件 1.2 原记顺序正确）、V10 两结论相容。规则 D 主会话对审计新增的类族主张独立复算：symbols.json 共 13204 个 vfunc 槽，0x5d8730 精确匹配 `?$DynamicVectorClass@PAVMultiplayerGameMode@@` slot2、0x5d8590 匹配 `?$VectorClass@PAVMultiplayerGameMode@@` slot2、0x5c5990 匹配 `?$DynamicVectorClass@PAVCoopCampaignClass@@` slot0。因此配对来自共享模板布局/家族（+4 数据、+8 计数、+0xc/+0xd 标志），不是同一具体类；不提升为函数地址的扁平符号命名，也不做运行期身份推断。审计剩余限制：shell 引号形式的 python3 -c 会因反斜杠转义破坏 needle，复算须用脚本文件。

## 3 控制与纪律复核

- 正控：三入口字节与 TSV 行一致；两 setter 与析构的 call/push 位点全部命中；两个已知 0x7c8e25 调用者的 push 0x7c8d20 命中。
- 负控：0x7c8d21/0x7c8b3e 均非调用目标；0x7c8e18（R296）继续零直接调用。
- 无 gamemd.exe 启动、无整段 md.detail=True、无孤儿取证脚本；后台等待命令收口后核对。
- 门禁/FACT_INDEX/不变量文件本轮未改；四件套按写入纪律另行追加。
