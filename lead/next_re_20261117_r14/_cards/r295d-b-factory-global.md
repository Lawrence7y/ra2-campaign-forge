# R295D-B — 工厂上层注册链与全局容器指针（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv（addr/bytes/mnemonic/operands 四列 TSV）、ra2bench/gamemd.exe、out/reverse/symbols.json。产物目录 _r295d/b/ 自建。全文无反引号，全 LF，CR=0。所有数字必须实测，禁止预估。

## 待回答的游戏代码问题
问题：工厂 0x5d82b0 分配 0x344 字节并构造 MPCooperative 对象后，这个对象指针写到哪个全局容器？该全局槽的地址与 PE 数据段字节如何对应，是否有静态 call/jmp 入边能追到注册函数 0x5d7ce0？

哪项观察能区分：若 insn.tsv 中存在对 0x5d82b0 返回值的静态存储（mov [全局],eax 或经寄存器中转）且该全局地址落在 PE 可映射数据段，并且从 0x5d7ce0 附近能找到对该全局的读取，则支持"工厂对象写入全局容器并由注册器消费"（H1）；若只有分配构造无静态存储、全局地址不可映射，则支持"对象脱离静态可见链"（H2）。

## 已知主会话基线（供交叉核对，不要照抄）
0x5d82b0 工厂 20 指令到首个 ret，唯一 push 立即数 0x344，call 0x7c8e17 与 0x5c1470；全 insn.tsv 中 0x344 作为 push/mov 立即数仅此一处；全 insn.tsv 中直接 call 0x5d82b0 零命中、直接 call 0x5c1470 仅 0x5d82e1。注册器 0x5d7ce0 的唯一外部直接 call 来自 0x52caf6（e8e5b10a00）。0xabfda0 写 0x7eed20（DynamicVectorClass of MultiplayerGameMode），六个派生 vt 在 0x7eee80/8c/98/a4/b0/bc。

## 交付（一条命令产出全部证据）
写 _r295d/b/cardB.py，运行后一次性输出 _r295d/b/cardB.txt，包含：
T1 工厂 0x5d82b0 完整指令窗（入口到首个 ret 含 ret），逐条 addr/bytes/mnemonic/operands；列出所有对 [绝对地址] 的写指令（mov [0x...],reg），给出地址与源寄存器。
T2 全局变量反向引用扫描：对 T1 找到的每个绝对写目标 G，在 insn.tsv 全局扫描所有引用 G 的指令（作为操作数出现），按 写/读/地址装载/call 间接 分类，输出地址、指令、分类；特别标注 0x5d7ce0 到 0x5d8200 函数窗内是否有对 G 的引用。
T3 注册器 0x5d7ce0 到 0x5d8200 函数窗内所有绝对全局引用（mov [0x...],reg / mov reg,[0x...] / push 0x... / lea reg,[0x...]），统计每个全局地址被引用次数与类别；重点核对 0xabfda0/0xabfda4/0xabfdb0/0xabfdb4 及任何落在 0xabf000..0xabffff 范围的地址。
T4 PE 数据段映射核对：用 pefile 或手工节表，确认 T2/T3 中每个全局地址能映射到 gamemd.exe 节内（给出节名、VirtualAddress、VirtualSize、文件偏移、原始 16 字节 hex），不可映射的逐个标注。
T5 入边扫描：全 insn.tsv 搜对 0x5d82b0、0x5d7ce0、0x52c9c4 的直接 E8/E9 引用（call/jmp），列出全部源地址与字节；对 0x5d7ce0 核对与已知 0x52caf6 的一致性。
T6 正反控自测：正控至少 3 条已知引用（0x52caf6 的 e8e5b10a00、0x5d82b0 内的 push 0x344、0x5c14a0 的 call 0x5c5a30）须被正确识别；反控至少 3 条非调用指令（0x5d82b0 首条、0x5c1470 首条、0x5c5a30 首条）须不误判为 call。末尾输出 SELFTEST PASS/N FAIL；任一 FAIL 不得交付结论。

## 纪律
不运行游戏，不做动态取证。严禁对整段 .text 开 md.detail=True 一次性 disasm；只读 insn.tsv 与小窗口 PE 读取。不追查 harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。不声称运行期对象身份或容器运行期值。报告须给出可复算脚本与输出 sha256。
