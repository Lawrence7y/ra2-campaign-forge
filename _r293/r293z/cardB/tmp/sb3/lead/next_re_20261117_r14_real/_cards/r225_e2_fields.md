# R225 E2 · 执行卡：0x7d68fb 的 15 个 LCType 站点 -> 目标字段偏移全表 + 0x7d6a1d 定体

## 环境与红线
- 工作目录 /home/t628/projects/ra2-campaign-forge；二进制 ra2bench/gamemd.exe，sha256 必须等于 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476（第一步先算并在输出首行打印）。
- 你的输出目录：/home/t628/projects/ra2-campaign-forge/_r225_r17/e2/ 。只允许写该目录，禁止写 R14_COMMON.md / GOAL_THREE_TARGETS_20261018.md / lead/LEAD_LOCK / STATUS_BOARD.md / BOARD_ARCHIVE.md / FACT_INDEX*。
- 严禁对整段 .text 开 detail=True 一次性 disasm()；只允许逐地址解码 + 流式字节扫描。现成库：
  sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r220_r17'); import lib_r220 as L
  （L.TLO/L.THI/.text 范围，L._insn(va) 单条解码，L.cfg(entry,cap=) 有界 CFG，L.stats(entry)，L.find_e8_calls_all_text(tgt)，L.dword/u16/u8/bytes_at，L.SHA）
- 所有命令带 timeout 300；不要留后台进程。一次脚本输出全部证据。

## 任务
宿主函数 0x7d68fb（上一轮实测：124 条 / 290 B / 唯一 ret 0x7d6a1c），体内有 15 个 E8 站点调用 0x7daf28（LCType 桥，四参：push lctype; push lcid; push 0/1 标志; push dest）。

### 必须产出
A. 用流式扫描自己求出：0x7d68fb 体内 E8 -> 0x7daf28 的站点地址全表（按地址升序），并逐个给出该站点对应的 4 个实参（用入口锚定 + 栈模拟，不要用"回溯最近 4 条 push"的粗糙切片；push/pop/add esp/lea esp 四类都要同步栈深度）。
B. 每站点的 dest 表达式原文（应为 lea eax,[esi + 0xNN] 之类），提取出 esi 偏移 0xNN，形成 (LCType id -> esi 偏移) 双射表，并检查是否有重复 id 或重复偏移。
C. 每站点调用后紧跟的布尔累积指令（or ebx,eax 之类）原文，以及 add esp,0xNN 清理点是哪些站点之后（清理量必须与 4 实参 x 4 B x 站点数自洽，给出自洽算式）。
D. 0x7d68fb 全部 [esi + X] 访问位移集合（按升序），以及该函数是否只有 esi 一个结构指针。
E. 0x7d6a1d 定体：有界 CFG 条数 / 字节 / ret 列表 / 块数 / 全部直接调用目标 / 全部间接调用槽 + IAT 名称 / 栈帧位移集合 / 首 8 条与末 8 条指令原文。
F. 0x7d6a1d 的全部 E8 站点（从其它函数调用它的地址）以及它是否被 0x7d68fb 以 push dword ptr [esi + 0xNN] 方式调用（给出该 push 的原文与偏移）。
G. 该 15 个 id 的字面量集合（升序 hex 列表）与 id 是否连续。

## 正反控（各自打印 PASS/FAIL）
P1 sha256 命中。
P2 站点 opcode 字节全为 0xE8。
P3 站点数必须等于 15（若不等，如实报告实测数字并给出原因分析，不得强行凑数）。
N1 find_e8_calls_all_text(0x7daf29)（+1 偏移）在整 .text 必须为 0。
N2 0x7d6a1d 不在 0x7d68fb 的 CFG 地址集合内（它是被调者，不是体内地址）。

## 输出格式
写到 _r225_r17/e2/out.txt（UTF-8 纯文本），最终回信给：
- sha256 一行
- A/B/C 三张表（每行一个站点：站点地址 | LCType id | esi 偏移 | dest 原文 | 累积指令）
- D 项位移集合一行
- E 项摘要（条数/字节/ret/块数/IAT 名列表）
- 正反控 4 行
- 3 条你认为主会话容易误读的口径（例如栈模拟、esi 复用、清理量归属）
不要修改任何主文档，不要 git 操作。
