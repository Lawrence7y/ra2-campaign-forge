# R225 E1 · 执行卡：堆三层 0x7cf7e8 / 0x7cfb13 / 0x7cffc8 逐支定体 + 被调者 0x7cfe1c / 0x7cfecd

## 环境与红线
- 工作目录 /home/t628/projects/ra2-campaign-forge；二进制 ra2bench/gamemd.exe，sha256 必须等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（第一步先算 sha256 并在输出首行打印）。
- 你的输出目录：/home/t628/projects/ra2-campaign-forge/_r225_r17/e1/ 。只允许写该目录，禁止写 R14_COMMON.md / GOAL_THREE_TARGETS_20261018.md / lead/LEAD_LOCK / STATUS_BOARD.md / BOARD_ARCHIVE.md / FACT_INDEX*。
- 严禁对整段 .text 开 detail=True 一次性 disasm()；只允许逐地址解码 + 流式字节扫描。可直接用现成库：
  sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
  （L.TLO/L.THI 为 .text 范围，L._insn(va) 解码单条，L.cfg(entry,cap=...) 有界 CFG，L.stats(entry)，L.find_e8_calls_all_text(tgt) 流式扫 E8，L.dword/u16/u8/bytes_at，L.SHA）
- 所有命令带 timeout 300；不要留后台进程。
- 一次取证纪律：尽量用一条脚本一次输出全部证据，不要逐条试探命令。

## 目标函数
1. 0x7cf7e8
2. 0x7cfb13
3. 0x7cffc8
4. 被调者 0x7cfe1c（由 0x7cfbdf 直接 call 到）
5. 被调者 0x7cfecd（由 0x7cfbee 直接 call 到）

## 必须产出的证据（每个函数一组）
A. 有界 CFG：条数、字节跨度、ret 地址列表（要求完整列出，不要只给个数）、块数（按 ret / 无条件 jmp / 条件跳转目标切块）。
B. 全部直接调用：E8 站点地址 + 目标地址 + 次数统计（dict）。
C. 全部间接调用：站点 + 解析出的槽地址 + IAT 名称（用 pefile 解析 import 表，自己写解析代码，不要抄别人的结论）。
D. 全部立即数 dword 全局引用：地址（0x87xxxx / 0xbxxxxx 区间）与出现次数。
E. 栈帧使用集合：所有 [ebp - X] 与 [ebp + X] 的位移集合（含无 0x 前缀写法，如 [ebp + 8]，正则要同时覆盖两位与十六进制写法）。
F. 分支统计：条件跳转条数、每条条件跳转的地址与目标。
G. 函数末尾 8 条指令与首 8 条指令的完整反汇编文本。
H. 该地址是否在 PE 导出表 / 是否有任何 E8 站点从其它函数调用它（列出全部站点地址）。

## 额外关系问题（必须回答）
Q1. 0x7cfb13 体内 0x7cfbdf → 0x7cfe1c 与 0x7cfbee → 0x7cfecd 两处调用各自压了几个实参（按 push 计数 + add esp 清理量交叉验证），并在调用点前后各列 6 条指令原文。
Q2. 0x7cf7e8 体内 0x7cfad6 → 0x7ca090 调用压了几个实参、0x7ca090 的 ret 地址与 CFG 条数。
Q3. 0x7cfe1c 与 0x7cfecd 是否互调、是否调回 0x7cfb13（给出 E8 目标表即可）。
Q4. 三函数中哪个能被 0x7cf7e8 链条到达（用 B 项直接调用表推导，给出链条文字描述）。

## 正反控（必须各自打印 PASS/FAIL）
P1 sha256 命中上述值。
P2 0x7cf7e8 / 0x7cfb13 / 0x7cffc8 的 CFG 首条指令均为 push 型序言（列出实际首条）。
N1 find_e8_calls_all_text(0x7cfb14)（目标 +1 偏移）必须为 0 个站点。
N2 本卡 5 个函数地址两两不重叠（CFG 覆盖区间不交叉）。

## 输出格式
写到 _r225_r17/e1/out.txt（UTF-8，纯文本），并在最终回信里给：
- sha256 一行
- 5 个函数的 A 项摘要（条数/字节/ret 数/块数）表
- Q1..Q4 的答案（带数字）
- 正反控 4 行
- 3 条你认为主会话容易误读的口径
不要修改任何主文档，不要 git 操作。
