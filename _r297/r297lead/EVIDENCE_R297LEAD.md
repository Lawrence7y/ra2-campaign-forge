# R295LEAD 静态本体证据 — mode 构造函数 vptr 安装与分配/释放器调用者界面

## 0 开局问题与判据

承接 R296（六 Initializer slot1 工厂薄壳/注册器）与 R297 容器链。本轮两问：

Q1：六个 mode 派生对象的构造函数 0x5c0dd0/0x5c6150/0x5ca630/0x5cb3a0/0x5c5ce0/0x5c1470 在字段写入与 vptr 安装上是否同构？
判据：首个 ret 内写型指令的偏移集合、直接 call 集合、vptr 写入值。H2 = 0x5c1470 异质。

Q2：0x7c8e17 分配器 thunk 与 0x7c8b3d 释放薄壳是否有同一宿主函数内的直接-call 配对？
判据：全语料两目标直接 call 者宿主集合交集与先后序。H1 = 有交集且 >=1 同宿主先后配对；H2 = 宿主分离。

## 1 语料基准

- insn.tsv sha 3677ef4c1fca8792（1392706 行，4 列制表符）
- gamemd.exe sha 73201cc021497c95（ImageBase 0x400000）
- symbols.json sha 4446f4f6917a33df（classes 988 条）
- 产物均为 LF、CR=0、反引号 0；未对 .text 开 detail=True 全段反汇编；无后台孤儿残留。

## 2 主会话独立复算（Q1，全部实测）

六构造函数首个 ret 定界，写型指令用严格内存目标解析（mov [mem],src / inc [mem] 等）：

- 0x5c0dd0：20 指令，1 写，1 call(0x5d5b60)，写 [esi]=0x7ee184 → MultiplayerBattle
- 0x5c6150：20 指令，1 写，1 call(0x5d5b60)，写 [esi]=0x7ee50c → MultiplayerManBattle
- 0x5ca630：20 指令，1 写，1 call(0x5d5b60)，写 [esi]=0x7ee6fc → MultiplayerSiege
- 0x5cb3a0：20 指令，1 写，1 call(0x5d5b60)，写 [esi]=0x7ee814 → UnholyAlliance
- 0x5c5ce0：20 指令，1 写，1 call(0x5d5b60)，写 [esi]=0x7ee424 → FreeForAll
- 0x5c1470（MPCooperative）：159 指令，26 写，15 call（11 唯一直接目标 + 3 间接），11 个唯一直接目标：
  0x477be0, 0x49b610, 0x49b720, 0x49caf0, 0x49e4f0, 0x53ecb0, 0x5c5a30, 0x5c5a80, 0x5d5b60, 0x7c8b3d, 0x7c8e17
- 0x5c1470 内 vptr 安装序列（address: bytes → value → symbols.json 类）：
  0x5c14a5 c70670e37e00 → 0x7ee370 = DynamicVectorClass<NodeNameType>
  0x5c14e1 c706784e7e00 → 0x7e4e78 = DynamicVectorClass<H>
  0x5c150b c706784e7e00 → 0x7e4e78 = DynamicVectorClass<H>
  0x5c1530 c70650e37e00 → 0x7ee350 = DynamicVectorClass<CoopCampaignClass>
  0x5c1540 c7077ce27e00 → 0x7ee27c = MPCooperative（写入 [edi]）
- 写偏移多重集（0x5c1470）：0×5, 4×1, 0x10×5, 0x14×4, 0x28×2, 0x40×1, 0x44×1, 0x48×1, 0x49×1, 0x4c×1, 0x50×1, 0x33c×1, 0x340×1, eax*4×1。
- +0x28 两写均为栈槽：0x5c15bc 895c2428 mov [esp+0x28],ebx 与 0x5c1630 89442428 mov [esp+0x28],eax，夹着 0x5c15c6 call 0x7c8e17；不是对象字段写，不能充当 R297 缺失的 +0x28 元素写。

PE 原始字节复核 12/12 PASS（0x5c0df8/0x5c6178/0x5ca658/0x5cb3c8/0x5c5d08 五薄壳 vptr 写；0x5c14a5/0x5c14e1/0x5c150b/0x5c1530/0x5c1540 五个 MPCooperative vptr 写；0x5c15bc/0x5c1630 两个栈槽写）。

正反控：0x5d86d9 mov [esi+4],0 / 0x5d7b4d mov [eax],edx / 0x5d7c14 inc [0xabfdb0] 均判为写；0x5d5ec7 mov eax,[0xabfda4] 判为读。

裁决 Q1 = H2：五薄壳各 20 指令/1 写/1 call/1 类 vptr，MPCooperative 159 指令/26 写/15 call/5 个不同 vptr 写入，且 [esi] 与 [edi] 写的是不同对象层次（四个嵌入 DynamicVectorClass 成员 + MPCooperative 本体）。不声称运行期对象身份。

## 3 主会话独立复算（Q2，全部实测）

- 直接 call 0x7c8e17：2832 处，宿主起点（前一条 ret 后首指令近似）1672 个。
- 直接 call 0x7c8b3d：4498 处，宿主起点 2918 个。
- 宿主交集 584；其中 alloc 先于 free 466，free 先于 alloc 118，含 >2 次调用 205。
- 入口体：0x7c8e17 6 指令（push 1; push [esp+8]; call 0x7c9442; pop ecx; pop ecx; ret），0x7c8b3d 4 指令（push [esp+4]; call 0x7c93e8; pop ecx; ret），两者均 c3 ret、零静态字段写。
- 反例样本（非简单配对）：0x42abf1 宿主先 3 次 call 0x7c8b3d 再 2 次 call 0x7c8e17；0x42c1b4 宿主 free/alloc 交替多次。说明两者是通用分配/释放接口，不是一一对配对。
- 裁决 Q2 = H1（弱式）：存在 584 个共享宿主且 466 个 alloc 先于 free，支持同一宿主内先后配对；但 118 个反向序证明不是严格一一配对，静态证据不足以给出对象生命周期语义。

## 4 子代理交付（待回收确认）

- 卡 A #1384 hy4flash-free/exec，申请 80 轮，实跑 27 轮/315 秒，无 OVERTIME；产物 _r297/r297da/cardA.py sha fe977928、cardA.txt sha 6d32254b；裁决 H2，与主会话复算一致。
- 卡 B #1385 hy4flash-free/exec，申请 80 轮；产物 _r297/r297db/cardB.py（最终 sha fe65069f）与 cardB.txt（最终 sha e4ca10e5）。T1 报 call_sites=0、intersection_count=0、裁决 H2，与主会话 2832/4498 及交集 584 直接矛盾；脚本自检 0 FAIL 但口径错误（cardB.py 中 call_target 单测通过却流式 T1 零命中，最终未修复）。卡 B 结论按规则 D 作废，Q2 以主会话复算为准。子代理进程与孤儿已清理。
- 卡 C #1386 deepseek/audit，50 轮上限；wait 多次超时未交付任何审计文本，按无交付处理。所有审计事项 P1..P8 由主会话复算替代（本证据第 2/3 节即逐条复算）。

## 5 未取得与纪律

- 未取得：0x5c1470 中 [esi] 四个嵌入 DynamicVectorClass 成员到 MPCooperative 字段的偏移映射（需 win-main 运行期对象身份）；0x7c8e17/0x7c8b3d 内部 0x7c9442/0x7c93e8 的真实堆 API 标识；R297 的 +0x28 元素字段写站点（本轮仅确认栈槽写，不构成元素写）。
- 全程只读 insn.tsv / PE 小窗口 / symbols.json；无动态取证；无元审计跑偏；收口确认无孤儿进程（cardB.py 重试与 wait_subagents 残留已清理）。
