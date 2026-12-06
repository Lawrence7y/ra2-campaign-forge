# R478 执行卡 B：GetCurrentThreadId 线程 ID 缓存结构独立证据

你是 t628 静态逆向独立复核员。轮次预算 80。目标：用与执行卡 A 不同的独立证据路径，检验 KERNEL32!GetCurrentThreadId 在 ra2bench/gamemd.exe 中的调用站点与返回值消费模型，重点检验候选解释：返回值被缓存到全局 0xB730E8，且两处站点构成写/读配对。禁止启动 gamemd.exe 或动态取证；禁止整段 .text detail=True 一次性 disasm；全段线性扫描只用 disasm_lite 或 <=64KB 分块流式迭代，命中处再单独 detail=True。背景口径（须独立核验）：ImageBase=0x400000，KERNEL32.dll FirstThunk RVA=0x3E10D0，GetCurrentThreadId idx64/hint0xFA，IAT VA=0x7E11D0，裸锚 ff15d0117e00；原始字节初测 .text 内 5 处命中（VA 0x411B3B/0x4C90D0/0x6BB9D2/0x7D13C5/0x7D1450），其中 0x4C90D6 有 cmp eax,[0xB730E8]，0x6BB9D8 有 mov [0xB730E8],eax；另两处写到 [esi]/[esi+4]。

必须一次性输出全部证据，写入 /home/t628/projects/ra2-campaign-forge/_r478/cardB_forensic.py、cardB_evidence.txt、cardB_summary.md；脚本自带正反控自测，结果显示在 evidence 中。至少包含：
1. 手工枚举 KERNEL32 import descriptor 的 OFT/FT（不要先假设 IAT VA），输出总项数、GetCurrentThreadId 的 idx/hint/name/OFT 项字节/IBN 原始字节，独立计算 IAT VA 与裸锚；相邻 idx63/65 名称作负控、HeapFree 作名称正控。输出文件 sha256 与段范围。
2. 原始文件字节搜索裸锚 ff15d0117e00 的全部命中（文件偏移/RVA/VA/段归属）；错锚 +1/+2、末字节 01、deadbeef 三个反控为 0；HeapFree 的 ff15 裸锚正控非零。
3. 分块多起点 disasm_lite（<=64KB 每块，避免 0x46F5A0 的 HLT 提前终止）枚举所有目标 VA=0x7E11D0 的 ff15 站点，输出每块起点/终点/有效指令数/resync 次数，与原始裸锚命中集合做集合相等比较。
4. 对 0xB730E8 全局做独立交叉引用扫描：在 .text 原始字节中搜索所有以 modrm 形式直接引用该绝对地址的指令（至少覆盖 cmp [0xB730E8],reg 与 mov [0xB730E8],reg 形态），逐处 detail 解码并分类读/写；判断“单点写入 + 单点读取”的缓存假设是否成立，若不成立列出实际读写站点。注意区分真实指令与数据/位移巧合，给出误报排除依据。
5. 逐站点 detail 解码 5 个 call 前后的 EAX 消费域与函数边界；给出 H1/H2/H3 判定；明确哪些结论是静态证据充分支撑，哪些需要 win-main 运行期参数值才能定。所有数字先实测再填，禁止预估；summary 用中文，evidence 为脚本完整 stdout，脚本可独立重跑。只写 _r478/，不要改其它任何文件。
