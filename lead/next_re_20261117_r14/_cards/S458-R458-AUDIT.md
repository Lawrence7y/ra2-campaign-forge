# S458-R458-AUDIT HY4-free 跨卡审计：IAT 0x7E1278 身份与三调用点栈账本一致性

工作目录 /home/t628/projects/ra2-campaign-forge，申请 65 轮，只读审计；产物只写 /home/t628/projects/ra2-campaign-forge/_r458/audit_recheck.md。禁止修改 EXE、FACT_INDEX、DISC_RECHECK.tsv、check_disc.py、四件套或任何门禁常量。禁止启动 gamemd.exe，禁止整段 .text detail 扫描。

背景：S458-R458-A 与 S458-R458-B 分别交付 _r458/cardA_evidence.txt+cardA_summary.md 与 cardB_evidence.txt+cardB_summary.md，均判 H1：0x7D101C 之后 add esp,0x14 是调用方 cdecl 延迟清栈，callee 0x7CF7E8 与 0x7D0A20 均 ret C3 自清 0。但两卡对 0x7D101C 调用前栈深叙述不同：A 称 0x7D1010 的基线因 HeapAlloc stdcall 自清而是 -12，进入 callee -32；B 称从函数入口 0x7D0F45 到 0x7D101C 净深 +12 dword，未对间接调用做自清模型。A 还断言 IAT 槽 0x7E1278 解析为 KERNEL32.dll!HeapAlloc，但也承认槽值 0x410c70 不按 jmp stub 解码。

本轮要回答：0x7E1278 这个 IAT/thunk 槽在导入表中究竟是什么函数；它的调用约定能否影响 0x7D1010 的原始栈账本；两卡 H1 是否仍同时成立，哪些表述必须纠偏。

区分观察：用 pefile 只读解析 IMPORT 目录，枚举所有以 0x7E1278 为 FirstThunk 地址或落入 IAT 范围的条目，给出 DLL、函数名、Thunk RVA/VA、IAT VA；检查 0x410C70 处的实际字节与反汇编；对照 0x7D0FFA call dword [0x7E1278] 前三条 push 与之后是否有 add esp,0xC。用一条 Python 命令一次输出所有证据、正反控与结论。

必须输出：
1. EXE SHA-256 与长度；pefile 解析出的 0x7E1278 导入解析结果。若无法从 FirstThunk 精确定位，明确说明并按 IAT 区间最近条目给候选，不臆造。
2. 0x410C70 及 0x7E1270..0x7E1280 的字节与局部反汇编；判断 0x410C70 是不是 jmp [import] thunk。
3. 0x7D0F45..0x7D1024 中三次间接 call（0x7D0FFA、以及两卡涉及的 0x7C9428 若相关）的目标槽与调用约定影响，逐条列出前序 push 数与后续清栈。
4. 对 A/B 两卡逐项裁定：E8 rel32 三处目标、ret C3 地址、callee ret 唯一性、栈账本偏移、锚点 0x7D0FD5 错一位、IAT 身份。指出哪些是实测、哪些是推断。
5. 结论：H1 是否被反证；若不反证，给出必须写入本轮摘要的纠偏措辞。反控：错误 IAT 地址、错误 SHA、错误 E8 目标各至少一项，确认脚本会判 False。

产物 /home/t628/projects/ra2-campaign-forge/_r458/audit_recheck.md。数字先实测再填。卡片正文禁止出现反引号。轮末记录实际轮次与是否 OVERTIME。
