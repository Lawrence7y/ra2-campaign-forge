# R477 执行卡 A：GetTickCount 真实调用链与 EAX 写回域

你是 t628 静态逆向执行员。轮次预算 80。目标：在 ra2bench/gamemd.exe 中闭合 KERNEL32!GetTickCount 的真实 IAT 调用链，产出主会话可复算的地址、字节序列、交叉引用与函数边界证据。禁止启动 gamemd.exe 或任何动态取证；禁止对整段 .text 开 md.detail=True 一次性 disasm；全段线性扫描只用 disasm_lite 或不超过 64KB 分块并释放，仅命中地址单独 detail=True。

背景口径：ImageBase=0x400000，KERNEL32.dll 的 FirstThunk RVA=0x3E10D0，GetTickCount 为 idx26，IAT VA = ImageBase + FirstThunk + 4*idx = 0x7E1138。裸锚字节预期 ff1538117e00。请先独立验证 import 表项名称与 hint（OriginalFirstThunk 0x793150 + 4*26），不要只信任背景值。

必须一次性输出全部证据，写入 /home/t628/projects/ra2-campaign-forge/_r477/cardA_forensic.py、cardA_evidence.txt、cardA_summary.md；脚本自带正反控自测，结果显示在 evidence 中。至少包含：
1. pefile 验证 KERNEL32 import 表 idx26 的名称与 Hint、FirstThunk/OriginalFirstThunk/IAT VA；正向控制用 HeapFree 或 VirtualQuery 真实名称，负向控制用错 idx 名称应为不同。
2. 按文件偏移映射读 IAT 槽 4 字节，与预期 0x7E1138 对比；读 OriginalFirstThunk[26] 指向的 IMAGE_IMPORT_BY_NAME 字节与名称。
3. 扫描 .text 中裸锚 ff1538117e00 的全部文件偏移/RVA/VA，错锚 +1/+2、末字节改 01、deadbeef 三个反控均应为 0 命中；HeapFree 裸锚正控应有非零命中。
4. 对每个真实命中站点，单独开 detail=True 反汇编前后至少 12 条指令，给出 call 指令地址、机器码、EAX 后续第一次被读或写的位置与指令、所属函数边界（向前找 prologue 与向后找 ret/int3 对齐），以及 E8 直接调用该 call 所在函数的交叉引用计数与示例地址。
5. 给出 H1（唯一真实调用）、H2（多处真实调用）、H3（无真实调用）判定和依据；所有数字先实测再填，禁止预估。

交付：summary 用中文，evidence 为完整脚本标准输出，脚本可独立重跑。只写 _r477/，不要改其它任何文件。
