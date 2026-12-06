# R477 执行卡 B：GetTickCount 锚点与 import 独立复核

你是 t628 静态逆向独立复核员。轮次预算 80。目标：用与主会话预期不同的独立路径复核 KERNEL32!GetTickCount（IAT VA 0x7E1138）在 ra2bench/gamemd.exe 中的存在性、裸锚命中集合与调用形态。禁止启动 gamemd.exe 或动态取证；禁止整段 .text detail=True 一次性 disasm；全段线性扫描只使用 disasm_lite 或不超过 64KB 分块流式迭代，命中处再单独 detail=True。

独立口径要求：不要先假设 IAT 地址为 0x7E1138，而是从 pefile 的 KERNEL32.dll import descriptors 解析 OriginalFirstThunk/FirstThunk，按序号逐项枚举并输出前若干项与 GetTickCount 的 idx、hint、name，再计算 IAT VA 与裸锚；从文件原始字节搜索裸锚（不是仅依赖 pefile 符号），并与 disasm_lite 解码出的 ff15 目标地址交叉验证。

必须一次性输出全部证据，写入 /home/t628/projects/ra2-campaign-forge/_r477/cardB_forensic.py、cardB_evidence.txt、cardB_summary.md；脚本自带正反控自测，结果显示在 evidence 中。至少包含：
1. KERNEL32 import 全表枚举统计（项数、与 GetTickCount 相邻项、hint/name），独立计算 IAT VA 和裸锚字节。
2. 原始文件字节搜索裸锚的全部命中（含 .text 及全文件各段归属），错锚 +1/+2、末字节 01、deadbeef 反控均为 0；HeapFree 裸锚正控非零。
3. disasm_lite 口径全段线性扫描所有 ff15 形式的 indirect call，筛选目标 VA 等于 0x7E1138 的站点，给出地址与附近 lite 指令序列；与原始字节命中集合做集合相等比较。
4. 对命中站点单独 detail 解码，报告 call 前后栈或寄存器使用与 EAX 写回域；如果零命中，报告零命中同形态参照（如 VirtualProtect 零命中）和 H3 判定依据。
5. 给出 H1/H2/H3 判定、与卡 A 可能结论的交叉验证要点、所有数字先实测再填。

交付：summary 用中文，evidence 为完整脚本标准输出，脚本可独立重跑。只写 _r477/，不要改其它任何文件。
