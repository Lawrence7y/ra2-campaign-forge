# R295C-A — 嵌入容器初始化调用体与字段布局（hy4flash-free/exec，80 轮）

工作目录：/home/t628/projects/ra2-campaign-forge
只读来源：_r281_lead/insn.tsv（addr/bytes/mnemonic/operands 四列 TSV）、ra2bench/gamemd.exe、out/reverse/symbols.json。产物目录 _r295c/a/ 自建。
本卡全部文本无反引号，全 LF，CR=0。所有数字必须实测，禁止预估。

## 待回答的游戏代码问题
问题：MPCooperative 构造体 0x5c1470 中五组嵌入 DynamicVectorClass 成员（this+0x58/+0xc4/+0x1a4/+0x264/+0x324）的初始化调用，究竟是同一通用 Vector 初始化器被不同参数复用，还是两条不同语义（一族仅设 vt/容量，另一族从参数读数据）？哪项观察能区分：看各调用体（0x5c5a30、0x53ecb0、0x477be0、0x5c5a80）是否读栈上构造参数并回写 [ecx+disp]，以及元素步长是 0xc 还是 0x18，且回写偏移是否落在 [0x0,0x14] 之外。

## 已知主会话基线（供交叉核对，不要照抄）
0x5c1470 前段：0x5c1499 lea esi,[edi+0x58] -> call 0x5c5a30；0x5c14b5 lea esi,[edi+0xc4] -> ebp=8 循环 call 0x53ecb0, add esi,0xc；0x5c14cd lea esi,[edi+0x1a4] 与 0x5c14f7 lea esi,[edi+0x264] -> ebp=8 循环 call 0x477be0, add esi,0x18；0x5c1521 lea esi,[edi+0x324] -> call 0x5c5a80。直接调用者仅 0x5d82e1（工厂 0x5d82b0）。

## 交付（一条命令产出全部证据）
写 _r295c/a/cardA.py，运行后可复算地输出 _r295c/a/cardA.txt，包含：
T1 四个初始化体（0x5c5a30、0x53ecb0、0x477be0、0x5c5a80）各按首个 ret 截断的完整指令序列（addr/bytes/mnemonic/operands），并统计每体指令数、ret 地址、直接 E8 call 目标集合、对 [ecx+disp] 的全部读写（disp 与宽度）、对 [esp+disp] 的全部读取（参数引用）。
T2 逐体裁决：哪一体写入 vt（立即数落在已知 vt 表 0x7e4e78/0x7ee350/0x7ee370/0x7ee27c 之一）、哪一体把栈参数写入字段、哪一体完全不写字段；给出 H1 强证/H2 弱证/H3 排除的机械判据与命中条目。
T3 元素跨步核算：对 0xc4 循环（步长 0xc，8 元素）与 0x1a4/0x264 循环（步长 0x18，8 元素），列出八个元素的绝对 this 相对偏移，指出首元素和末元素偏移，并核对与对应初始化体内部字段上限 disp 是否相容。
T4 从 insn.tsv 全局找 0x5c5a30/0x5c5a80/0x53ecb0/0x477be0 的调用者数量；对 0x5c5a30 与 0x5c5a80 列出全部调用地址，判断它们是否为 MPCooperative 专用。
T5 PE 原始字节核对：对 T1 每体首 8 条指令与全部写 [ecx+disp] 的指令，用 pefile 或手工节表按 ImageBase 0x400000 读 gamemd.exe 原始字节，逐条给出 hex 串与 insn.tsv 第二列一致性计数（一致/总数）。
T6 正反控自测：正控至少 3 条已知写（0x5c14a5、0x5c14e1、0x5c150b）须判为写；反控至少 3 条纯读（如 0x5c1470/0x5c1474）须判为非写；E8 目标解析在 0x5c14a0 上须得 0x5c5a30。末尾输出 SELFTEST PASS/N FAIL；任一 FAIL 不得交付结论。

## 纪律
不运行游戏，不做动态取证。严禁对整段 .text 开 md.detail=True 一次性 disasm；只读 insn.tsv 与小窗口 PE 读取。不追查 harness/server.py/re_guardian.py/re-tool 源码、历史取消原因、COMPACT_STATE 槽窗口、st_mtime_ns、控制字符普查。不声称运行期对象身份。报告结论须给出可复算脚本与哈希。
