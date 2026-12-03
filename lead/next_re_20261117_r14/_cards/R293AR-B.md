# 卡 R293AR-B · 0x7cbe1c 消费循环上层调用链独立复算

## 角色
执行员（exec），申请 80 轮。

## 待答问题与区分观察
问题：R293AQ 审计提出 0x7cbe1c 消费循环的 11 个更上层调用者 0x6bd718、0x6bd92f、0x6bdaf4、0x6bdc8c、0x6bdd29、0x6be1b0、0x6bec51、0x7cd8f3、0x7cd912、0x7d4ad8、0x7dc70c，主会话当时未逐条复算，仅记为线索。这些地址能否由 TSV 中的直接 call 边独立重建并给出可复算的调用链？
区分观察：若对每个候选地址，都存在一条从该地址所在函数体到 0x7cbe1c 或其四个直接调用者 0x7cbde4、0x7cbdf5、0x7cbe04、0x7cbe13 的直接 call 边，且该 call 指令的目标操作数与被调用者入口地址一致，则给出逐条边和裸字节；若某地址只是数据引用、间接调用、或落在函数中间而非 call 指令地址，则标 REFUTED，不得把审计线索升格为事实。

## 输入与基线
- EXE ra2bench/gamemd.exe，ImageBase 0x400000，sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476。
- 指令表 _r281_lead/insn.tsv，每行 地址 TAB 裸字节 TAB 助记 TAB 操作数，VA 升序，sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e，1392706 行。
- 0x7cbe1c 消费循环：0x7cbe56 mov eax,[0xb78bc0]、0x7cbe5f mov ecx,[0xb78bbc]、0x7cbe6d mov eax,[esi]、0x7cbe73 ff d0 call eax、0x7cbe78 cmp esi,[0xb78bc0]、0x7cbe7e jae 0x7cbe6d。
- 四个直接调用者所在地址：0x7cbde4、0x7cbdf5、0x7cbe04、0x7cbe13；薄包装入口 0x7cbddc、0x7cbded、0x7cbdfe、0x7cbe0d。
- 11 个待复核候选地址：0x6bd718、0x6bd92f、0x6bdaf4、0x6bdc8c、0x6bdd29、0x6be1b0、0x6bec51、0x7cd8f3、0x7cd912、0x7d4ad8、0x7dc70c。注意这些是审计列出的地址，可能是 call 指令地址、函数入口或中间指令地址，必须先由 TSV 判定形态，不得预设。

## 任务（一次命令产出全部证据）
1. 只读复算 EXE 与 insn.tsv 的 SHA256、TSV 行数、pefile 段表；确认候选地址落 .text 且按节换算文件偏移。
2. 一次流式扫描 insn.tsv，建立全量直接 call 边映射：助记以 call 开头且操作数为裸十六进制目标地址（可带 h 后缀或前缀 0x，解析成整数），键为目标 VA，值为 call 指令地址列表。输出映射规模与解析失败样例计数。
3. 对整个调用链做两层展开：
   - 第一层：列出目标为 0x7cbe1c、0x7cbde4、0x7cbdf5、0x7cbe04、0x7cbe13、0x7cbddc、0x7cbded、0x7cbdfe、0x7cbe0d 的全部 call 指令 VA 及其裸字节、助记、操作数。
   - 第二层：对每个审计候选地址，输出其自身 TSV 行及前后 6 条指令，判定它是否是第一层某条 call 指令的地址；若不是，检查它是否是某个第一层 call 指令所在函数的入口，给出该入口判定依据（如前一条为 ret 或 int3 或对齐 nop、后接 push 或 sub esp 序言）。逐条给 CONFIRMED 或 REFUTED 与理由。
4. 对 11 个候选中确认成立者，输出从候选地址到 0x7cbe1c 的完整直接调用边链；对不成立者明确写未见直接 call 边，不推测间接路径。
5. 正控：验证扫描器对人工样本行 E8 00000000 call 0x401005 能解析出目标 0x401005；负控：验证对 call eax 或 call dword ptr [0x1234] 不产生直接 call 边。输出两份控制结果。
6. 将结果、逐条裁定、未决项写入 _r293/r293ar/cardB/report.txt 与 summary.json，不改仓库既有文件。

## 纪律
只读静态取证。不启动 gamemd.exe、不动态采样、不整段 detail 反汇编，全段扫描只用流式 TSV 与分块裸字节扫描。所有数字实测，不预估；不给函数定名或把启发式当事实；函数入口判定只作启发式依据，不作运行期事实。一个 python3 here-doc 完成检索、统计、校验、正负控。产物只写 _r293/r293ar/cardB/。最后一行 DONE。
