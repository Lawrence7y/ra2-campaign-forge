# R478 执行卡 A：WaitForMultipleObjects 调用链与 WAIT_TIMEOUT 消费域

你是 t628 静态逆向执行员。轮次预算 80。目标：在 ra2bench/gamemd.exe 中闭合 KERNEL32!WaitForMultipleObjects 的真实 IAT 调用链，产出主会话可复算的地址、字节序列、交叉引用与函数边界证据。禁止启动 gamemd.exe 或任何动态取证；禁止对整段 .text 开 md.detail=True 一次性 disasm；全段线性扫描只用 disasm_lite 或不超过 64KB 分块流式迭代并释放，仅命中地址单独 detail=True。背景口径（须独立核验，不可只信背景）：ImageBase=0x400000，KERNEL32.dll FirstThunk RVA=0x3E10D0，idx27/hint0x2CC，IAT VA=0x7E113C，裸锚字节 ff153c117e00；原始字节初测 .text 内 3 处命中（VA 0x664639/0x787E21/0x787F23）。已知上一轮整段 disasm_lite 在 0x46F5A0 因 HLT 提前终止，线性扫描必须分块多起点 resync。

必须一次性输出全部证据，写入 /home/t628/projects/ra2-campaign-forge/_r478/cardA_forensic.py、cardA_evidence.txt、cardA_summary.md；脚本自带正反控自测，结果显示在 evidence 中。至少包含：
1. pefile 从 import descriptor 枚举 KERNEL32 全表并定位 WaitForMultipleObjects 的 idx/hint/OFT/FT/IAT VA；从 OFT[27] 指向的 IMAGE_IMPORT_BY_NAME 原始字节读回名字与 hint，相邻 idx26/28 作负控，HeapFree 作正控；FT[27] 原始槽字节与 IAT VA 比对。文件 sha256 与 .text 段范围一并输出。
2. 原始文件字节搜索裸锚 ff153c117e00 的全部命中（文件偏移/RVA/VA/段归属）；错锚 +1/+2、末字节 01、deadbeef 三个反控都为 0；WaitForMultipleObjectsEx 或另一个非目标 IAT 裸锚作形态正控。
3. 分块多起点 disasm_lite（<=64KB 每块）枚举所有 ff15 间接 call 且目标 VA=0x7E113C 的站点，输出每块起点/终点/有效指令数与 resync 次数；与原始裸锚命中集合做集合相等比较，差值必须为 0。
4. 逐站点 detail=True 解码前后至少 16 条指令：call 地址/机器码、入栈参数来源（尤其 bWaitAll=1、dwMilliseconds=0x12=18）、call 后 EAX 第一次读/写的位置和指令、0x102(WAIT_TIMEOUT) 判定分支去向、所属函数边界（向前找 prologue/push ebp 或典型入口，向后找 ret/int3 对齐），以及访问该函数入口的 E8 直接调用交叉引用计数与示例地址（用可复算的字节搜索或稳定入口定位，不预估；若无法稳定定位则明确记为仍缺证据并说明原因）。
5. 给出 H1（唯一真实调用）/H2（多处真实调用）/H3（无真实调用）判定和依据；所有数字先实测再填，禁止预估；summary 用中文，evidence 为脚本完整 stdout，脚本可独立重跑。只写 _r478/，不要改其它任何文件。
