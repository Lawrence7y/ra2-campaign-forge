# R295D-A — 三初始化体分配分支 ret 前置条件与函数族同源核验（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv（addr/bytes/mnemonic/operands 四列 TSV）、ra2bench/gamemd.exe、out/reverse/symbols.json。产物目录 _r295d/a/ 自建。全文无反引号，全 LF，CR=0。所有数字必须实测，禁止预估。

## 待回答的游戏代码问题
问题：0x5c5a30、0x477be0、0x5c5a80 三个初始化体在 capacity 大于零时走分配分支，到首个 ret 之前存在两条路径：一条经 call 0x7c8e17 分配并写回 [esi+4]，另一条直接把第二栈参写入 [esi+4] 后返回。究竟是哪条分支条件、哪条指令序列区分这两条返回路径？三体是否仅 vt 常量不同、其余字节同构（同一函数族的三份 vt 特化）？

哪项观察能区分：逐字节比对三体从入口到第二 ret 的指令，若除 vt 立即数（0x7ee390 / 0x7e4db8 / 0x7ee3b0）与地址位移外全部助记符/操作数同构，则支持同一函数族特化（H1）；若某体出现不同的分支条件、额外字段写或不同的分配调用序列，则支持异源（H2）。

## 已知主会话基线（供交叉核对，不要照抄）
0x5c5a30 入口 0x5c5a30，首 ret 0x5c5a5e，第二 ret 0x5c5a77；0x477be0 入口 0x477be0，首 ret 0x477c0e，第二 ret 0x477c27；0x5c5a80 入口 0x5c5a80，首 ret 0x5c5aae，第二 ret 0x5c5ac7。三体均读 [esp+4] 与 [esp+0xc]，均 call 0x7c8e17，写 [esi+4]/[esi+8]/[esi]/[esi+0xc]/[esi+0xd]。

## 交付（一条命令产出全部证据）
写 _r295d/a/cardA.py，运行后一次性输出 _r295d/a/cardA.txt，包含：
T1 三体完整指令窗（从入口到第二 ret 含 ret 本身）逐条 addr/bytes/mnemonic/operands，按体分节。
T2 逐体控制流机械重构：列出所有条件跳转（je/jne/jg 等）的源地址、目标地址、是否落在同体内；列出两个 ret 各自的全路径前置条件（按栈参 eax=[esp+4]、ecx=[esp+0xc]、edx=0 的比较序列给出布尔条件）。
T3 三体同构裁决：把三体指令序列按相对地址归一化（减去体入口）、把 vt 立即数统一成占位符 VT、把绝对 call 目标统一成占位符 CALL，做逐条三元组对比；输出归一化长度、差异条数与差异明细；给出 H1/H2 判据与命中结论。
T4 分配尺寸链：列出三体中 shl eax,2 / push eax / call 0x7c8e17 / add esp,4 / mov [esi+4],eax 的完整五条指令地址与字节，确认分配尺寸等于首栈参乘 4。
T5 PE 字节核对：对 T1 每体全部指令用 pefile 或手工节表按 ImageBase 0x400000 从 gamemd.exe 读原始字节，逐条给出 hex 串与 insn.tsv 第二列一致性（一致数/总数），任一体不一致须定位到具体地址。
T6 正反控自测：正控至少 3 条已知写（0x5c5a4e、0x477bf8、0x5c5a98 均写 [esi] vt）须判为写；反控至少 3 条纯读（0x5c5a30、0x477be0、0x5c5a80 的 mov eax,[esp+4]）须判为非写；ret 识别在 0x5c5a5e/0x477c0e/0x5c5aae 上须命中；je 目标解析在 0x5c5a4e 上须得 0x5c5a74。末尾输出 SELFTEST PASS/N FAIL；任一 FAIL 不得交付结论。

## 纪律
不运行游戏，不做动态取证。严禁对整段 .text 开 md.detail=True 一次性 disasm；只读 insn.tsv 与小窗口 PE 读取。不追查 harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。不声称运行期对象身份。报告须给出可复算脚本与输出 sha256。
