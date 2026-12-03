# R295C-B — 工厂 0x5d82b0 上层调用链与 0x344 尺寸布局（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv、ra2bench/gamemd.exe、out/reverse/symbols.json。产物目录 _r295c/b/ 自建。
本卡全部文本无反引号，全 LF，CR=0。所有数字必须实测，禁止预估。

## 待回答的游戏代码问题
问题：工厂 0x5d82b0 分配 0x344 字节后调用 MPCooperative 构造体 0x5c1470，但构造体写入的第五嵌入成员起点 +0x324 加 8 元素 0x18 跨步已越过 0x344。哪项观察能区分这两个候选解释：H1 0x344 是分配尺寸但构造体只写各数组的前若干槽（循环次数或跨步与基线不同，或溢出旧版布局）；H2 0x344 只覆盖到某成员前的字段，后面的 lea 写入属于另一对象或编译器重排，工厂实际分配更大。判据是：从 insn.tsv 全局解析 0x5d82b0 的引用/间接落点，核对 0x344 之外是否存在第二分配或重分配，以及构造体内五组 lea 的目标是否全部在 [edi,edi+0x344) 之内。

## 已知主会话基线（供交叉核对）
0x5d82b0: push 0x344; call 0x7c8e17; test eax,eax; je 0x5d82e9; 五次成对 push [esp+0x14]/[esp+0x18]; mov ecx,eax; call 0x5c1470; ret 0x18。全表直接 E8 call 0x5d82b0 命中 0 处；直接 call 0x5c1470 仅 0x5d82e1。

## 交付（一条命令产出全部证据）
写 _r295c/b/cardB.py，运行后一条命令输出 _r295c/b/cardB.txt，包含：
T1 0x5d82b0 首个 ret 之前完整指令序列（addr/bytes/mnemonic/operands），并统计指令数、全部 call 目标、全部 push 立即数、[esp+disp] 读集合。
T2 全 insn.tsv 扫描所有操作数文本包含 0x5d82b0 的指令（不仅是 E8 call），逐条列 addr/bytes/mnemonic/operands；再扫描直接/间接跳表或全局数据引用能定位到该地址的线索（若查不到就明确说零命中，不得臆测）。
T3 全 insn.tsv 扫描所有以 0x344 为立即数的 push/mov 指令（push 0x344、mov reg,0x344），统计出现次数与地址分布（按宿主函数粗定位到最近的前一个 ret 之后地址），判断 0x344 是否仅此一处。
T4 0x5c1470 内所有 lea reg,[edi+disp] 的 disp 列表，与 0x344 做大小比较；对 +0x324 起始的 8 元素 0x18 跨步列出八元素偏移与末元素结束偏移，明确给出是否越界及越界字节数。
T5 PE 原始字节核对：对 T1 全部指令与 T2/T3 关键地址按 ImageBase 0x400000 读原始字节，给出 hex 串与 insn.tsv 第二列一致性计数。
T6 正反控自测：正控 0x5d82b0 首两条指令须解析为 push 0x344 与 call 0x7c8e17；反控至少 3 条非 push 立即数指令须判为非分配尺寸；0x344 扫描对 0x5d82b0 必须命中。末尾输出 SELFTEST PASS/N FAIL，FAIL 不得交付。

## 纪律
不运行游戏，不做动态取证。严禁对整段 .text 开 md.detail=True 一次性 disasm；只读 insn.tsv 与小窗口 PE 读取。不追查 harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。不声称运行期对象身份。报告结论须给出可复算脚本与哈希。
